import { z } from 'zod'
import { AuthError } from '../../core/errors'
import { jsonResponse } from '../../core/http'
import {
  BACKUP_CODE_COUNT,
  generateBackupCodes,
  hashBackupCode,
} from '../../twofactor/backup-codes'
import { sessionCookie } from '../cookies'
import type { AuthRoute } from '../handler'
import { parseBody } from '../parse'
import { proveOwnership } from '../two-factor'

export const DISABLE_RULE = { name: 'two-factor-disable:user', limit: 5, windowSeconds: 15 * 60 }
export const CODES_RULE = { name: 'two-factor-codes:user', limit: 5, windowSeconds: 3600 }

const disableBody = z.object({
  password: z.string().max(1024).optional(),
  code: z.string().max(32).optional(),
  backupCode: z.string().max(64).optional(),
})

const notEnabled = () =>
  new AuthError('VALIDATION_ERROR', 'Two-factor authentication is not enabled.', {
    reason: 'not_enabled',
  })

/**
 * Turns two-factor off. Needs a recent sign-in and proof it is the owner: the password, or for a
 * user who has none (signed up through a provider) a current code or a backup code. Wrong answers
 * are limited per user, so a stolen session cannot guess its way past this.
 */
export const disableTwoFactor: AuthRoute = {
  method: 'POST',
  path: '/two-factor/disable',
  auth: 'fresh',
  summary: 'Turn two-step sign-in off',
  body: disableBody,
  async handler(context) {
    const { deps } = context
    const { user, session } = context.state!
    await deps.limiter.enforce(DISABLE_RULE, user.id)
    const input = parseBody(disableBody, await context.readBody())
    if (!user.twoFactorEnabled) throw notEnabled()

    await proveOwnership(deps, user, input)

    const issued = await deps.storage.transaction(async (tx) => {
      await tx.twoFactor.delete(user.id)
      await tx.backupCodes.replaceAll(user.id, [])
      await tx.users.update(user.id, { twoFactorEnabled: false, updatedAt: deps.clock() })
      return deps.sessions.rotate(session, tx)
    })
    await deps.runHook('twoFactor.disabled', { userId: user.id })
    return jsonResponse(200, { status: 'disabled' }, [sessionCookie(deps, issued.token)])
  },
}

/** New backup codes, shown once. The old set stops working, used or not. */
export const regenerateBackupCodes: AuthRoute = {
  method: 'POST',
  path: '/two-factor/backup-codes',
  auth: 'fresh',
  summary: 'Replace the backup codes',
  body: disableBody,
  async handler(context) {
    const { deps } = context
    const { user } = context.state!
    await deps.limiter.enforce(CODES_RULE, user.id)
    const input = parseBody(disableBody, context.request.body ? await context.readBody() : {})
    if (!user.twoFactorEnabled) throw notEnabled()
    await proveOwnership(deps, user, input)
    const backupCodes = generateBackupCodes(BACKUP_CODE_COUNT)
    const hashes = await Promise.all(backupCodes.map((code) => hashBackupCode(user.id, code)))
    await deps.storage.backupCodes.replaceAll(user.id, hashes as Uint8Array[])
    return jsonResponse(200, { backupCodes })
  },
}
