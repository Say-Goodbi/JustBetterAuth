import { z } from 'zod'
import { normalizeEmail } from '../../core/email'
import { AuthError } from '../../core/errors'
import { sessionCookie } from '../cookies'
import { jsonResponse } from '../../core/http'
import { ipKey } from '../../core/rate-limit'
import { preparePassword } from '../../password/policy'
import type { AuthRoute } from '../handler'
import { parseBody } from '../parse'
import { consumeToken, issueToken } from '../tokens'

const forgotBody = z.object({ email: z.string().max(320) })
const resetBody = z.object({ token: z.string().min(1).max(200), newPassword: z.string().max(1024) })

export const FORGOT_IP_RULE = { name: 'forgot:ip', limit: 10, windowSeconds: 3600 }
export const FORGOT_ADDRESS_RULE = { name: 'forgot:address', limit: 3, windowSeconds: 3600 }
export const RESET_IP_RULE = { name: 'reset:ip', limit: 20, windowSeconds: 3600 }

/** Same answer whether or not the address is registered. */
export const forgotPassword: AuthRoute = {
  method: 'POST',
  path: '/password/forgot',
  auth: 'none',
  summary: 'Mail a password reset link (same answer whether the address exists or not)',
  body: forgotBody,
  async handler(context) {
    const { deps } = context
    await deps.limiter.enforce(FORGOT_IP_RULE, ipKey(context.ip))
    const email = normalizeEmail(parseBody(forgotBody, await context.readBody()).email)
    await deps.limiter.enforce(FORGOT_ADDRESS_RULE, email)

    const user = await deps.storage.users.byEmail(email)
    if (user) {
      const issued = await issueToken(deps.storage, deps.clock, {
        userId: user.id,
        type: 'reset_password',
        ttlSeconds: deps.config.emailPassword.resetTtlSeconds,
      })
      const url = new URL(deps.config.pages.resetPassword, deps.config.baseUrl)
      url.searchParams.set('token', issued.token)
      deps.sendEmail({
        type: 'reset_password',
        to: user.email,
        user: { id: user.id, ...(user.name ? { name: user.name } : {}) },
        url: url.toString(),
        expiresAt: issued.expiresAt,
      })
    }
    return jsonResponse(200, { status: 'reset_sent' })
  },
}

/**
 * The new password is checked before the token is spent, so a refused password does not burn the
 * link. Resetting proves control of the mailbox (the address becomes verified), ends every session
 * and signs nobody in: a user with a second factor still has to pass it.
 */
export const resetPassword: AuthRoute = {
  method: 'POST',
  path: '/password/reset',
  auth: 'none',
  summary: 'Set a new password with a reset token; signs every session out',
  body: resetBody,
  async handler(context) {
    const { deps } = context
    await deps.limiter.enforce(RESET_IP_RULE, ipKey(context.ip))
    const input = parseBody(resetBody, await context.readBody())

    const password = preparePassword(input.newPassword, deps.policy)
    if ((await deps.checkBreached(password)) === 'breached') {
      throw new AuthError('BREACHED_PASSWORD')
    }
    const passwordHash = await deps.hasher.hash(password)

    // A lost race is reported by returning null, not by throwing: leaving a transaction by an error
    // rolls it back, and a rollback must never undo the winner's work.
    const user = await deps.storage.transaction(async (tx) => {
      const userId = await consumeToken(tx, deps.clock, input.token, 'reset_password')
      if (!userId) return null
      const now = deps.clock()
      const current = await tx.users.byId(userId)
      if (!current) return null
      const updated = await tx.users.update(userId, {
        passwordHash,
        emailVerifiedAt: current.emailVerifiedAt ?? now,
        // An address nobody has verified may be a squatter's: whatever second factor is on it is theirs.
        ...(current.emailVerifiedAt === null ? { twoFactorEnabled: false } : {}),
        updatedAt: now,
      })
      await tx.verifications.deleteByUser(userId)
      await tx.sessions.deleteByUser(userId)
      if (current.emailVerifiedAt === null) {
        await tx.twoFactor.delete(userId)
        await tx.backupCodes.replaceAll(userId, [])
      }
      return updated
    })
    if (!user) throw new AuthError('TOKEN_INVALID')

    deps.sendEmail({
      type: 'password_changed',
      to: user.email,
      user: { id: user.id, ...(user.name ? { name: user.name } : {}) },
    })
    await deps.runHook('password.changed', { userId: user.id })
    return jsonResponse(200, { status: 'password_reset' })
  },
}

const changeBody = z.object({
  currentPassword: z.string().max(1024),
  newPassword: z.string().max(1024),
  revokeOtherSessions: z.boolean().default(true),
})

/** Guesses of the current password, per user: a stolen session must not be a password oracle. */
export const CHANGE_USER_RULE = { name: 'change:user', limit: 5, windowSeconds: 15 * 60 }

/**
 * Needs a recent sign-in and the current password. The session gets a new token (a privilege
 * change) but keeps its creation time, so this does not count as a new sign-in.
 */
export const changePassword: AuthRoute = {
  method: 'POST',
  path: '/password/change',
  auth: 'fresh',
  summary: 'Change the password; signs the other sessions out',
  body: changeBody,
  async handler(context) {
    const { deps } = context
    const { user, session } = context.state!
    await deps.limiter.enforce(CHANGE_USER_RULE, user.id)
    const input = parseBody(changeBody, await context.readBody())

    if (!(await deps.verifier.verify(user.passwordHash, input.currentPassword))) {
      throw new AuthError('INVALID_CREDENTIALS')
    }
    const password = preparePassword(input.newPassword, deps.policy)
    if ((await deps.checkBreached(password)) === 'breached') {
      throw new AuthError('BREACHED_PASSWORD')
    }
    const passwordHash = await deps.hasher.hash(password)

    // One transaction: the new hash, the ended sessions, the dead reset links and the new session
    // token commit together, so a failure cannot leave a changed password and an error response.
    const issued = await deps.storage.transaction(async (tx) => {
      await tx.users.update(user.id, { passwordHash, updatedAt: deps.clock() })
      await tx.verifications.deleteByUser(user.id, 'reset_password')
      if (input.revokeOtherSessions) await tx.sessions.deleteByUser(user.id, { except: session.id })
      return deps.sessions.rotate(session, tx)
    })

    deps.sendEmail({
      type: 'password_changed',
      to: user.email,
      user: { id: user.id, ...(user.name ? { name: user.name } : {}) },
    })
    await deps.runHook('password.changed', { userId: user.id })
    return jsonResponse(200, { status: 'password_changed' }, [sessionCookie(deps, issued.token)])
  },
}
