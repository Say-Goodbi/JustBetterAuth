import { z } from 'zod'
import { AuthError } from '../../core/errors'
import { jsonResponse } from '../../core/http'
import {
  BACKUP_CODE_COUNT,
  generateBackupCodes,
  hashBackupCode,
} from '../../twofactor/backup-codes'
import { base32Encode } from '../../twofactor/base32'
import { generateTotpSecret, otpauthUri, verifyTotp } from '../../twofactor/totp'
import { sessionCookie } from '../cookies'
import type { AuthRoute } from '../handler'
import { parseBody } from '../parse'
import { openSecret, proveOwnership } from '../two-factor'

export const ENABLE_RULE = { name: 'two-factor-enable:user', limit: 5, windowSeconds: 3600 }
export const CONFIRM_RULE = { name: 'two-factor-confirm:user', limit: 10, windowSeconds: 15 * 60 }

const confirmBody = z.object({ code: z.string().max(32) })
const enableBody = z.object({ password: z.string().max(1024).optional() })

/**
 * Starts enrollment: a fresh secret, stored sealed and inactive. Nothing about sign-in changes until
 * a code from the authenticator app confirms it. A user who already has two-factor cannot start a
 * new enrollment (that would turn it off for them); they disable it first.
 */
export const enableTwoFactor: AuthRoute = {
  method: 'POST',
  path: '/two-factor/enable',
  auth: 'fresh',
  summary: 'Start two-step sign-in: returns the TOTP secret to confirm',
  body: enableBody,
  async handler(context) {
    const { deps } = context
    const { user } = context.state!
    await deps.limiter.enforce(ENABLE_RULE, user.id)
    const input = parseBody(enableBody, context.request.body ? await context.readBody() : {})
    if (user.emailVerifiedAt === null) {
      // On an address nobody has verified, a second factor could be a squatter's.
      throw new AuthError('VALIDATION_ERROR', 'Verify your email address first.', {
        reason: 'email_not_verified',
      })
    }
    // Enrolling changes how the owner signs in: a stolen session alone must not be able to do it.
    // (A user who signed up through a provider has no password; their session is the proof.)
    if (user.passwordHash) await proveOwnership(deps, user, { password: input.password })
    if (user.twoFactorEnabled) {
      throw new AuthError('VALIDATION_ERROR', 'Two-factor authentication is already enabled.', {
        reason: 'already_enabled',
      })
    }

    const secret = generateTotpSecret()
    const text = base32Encode(secret)
    const sealed = await deps.config.sealer.seal({
      rowId: user.id,
      column: 'totp',
      plaintext: text,
    })
    await deps.storage.twoFactor.upsert({
      userId: user.id,
      secretEnc: sealed.ciphertext,
      encKeyVersion: sealed.keyVersion,
      confirmedAt: null,
      lastUsedStep: null,
      createdAt: deps.clock(),
    })
    return jsonResponse(200, {
      secret: text,
      otpauthUri: otpauthUri({ secret, issuer: deps.config.twoFactor.issuer, account: user.email }),
    })
  },
}

/**
 * Finishes enrollment with a code from the app. The confirming code's time step is recorded as used
 * (it cannot be replayed at the first sign-in), ten backup codes are made and shown once, the other
 * sessions end (they never passed the new factor) and this one gets a new token.
 */
export const confirmTwoFactor: AuthRoute = {
  method: 'POST',
  path: '/two-factor/confirm',
  auth: 'fresh',
  summary: 'Confirm two-step sign-in with a first code; returns the backup codes',
  body: confirmBody,
  async handler(context) {
    const { deps } = context
    const { user, session } = context.state!
    await deps.limiter.enforce(CONFIRM_RULE, user.id)
    const { code } = parseBody(confirmBody, await context.readBody())

    const row = await deps.storage.twoFactor.get(user.id)
    if (!row || row.confirmedAt !== null || user.twoFactorEnabled) {
      throw new AuthError('VALIDATION_ERROR', 'There is no enrollment waiting for confirmation.', {
        reason: 'not_pending',
      })
    }
    const step = await verifyTotp(await openSecret(deps, row), code, deps.clock(), null)
    if (step === null || !(await deps.storage.twoFactor.markStep(user.id, step))) {
      throw new AuthError('MFA_INVALID_CODE')
    }

    const backupCodes = generateBackupCodes(BACKUP_CODE_COUNT)
    const hashes = await Promise.all(backupCodes.map((c) => hashBackupCode(user.id, c)))
    const now = deps.clock()
    const issued = await deps.storage.transaction(async (tx) => {
      await tx.twoFactor.upsert({ ...row, confirmedAt: now, lastUsedStep: step })
      await tx.backupCodes.replaceAll(user.id, hashes as Uint8Array[])
      await tx.users.update(user.id, { twoFactorEnabled: true, updatedAt: now })
      await tx.sessions.deleteByUser(user.id, { except: session.id })
      return deps.sessions.rotate(session, tx)
    })
    await deps.runHook('twoFactor.enabled', { userId: user.id })
    return jsonResponse(200, { backupCodes }, [sessionCookie(deps, issued.token)])
  },
}
