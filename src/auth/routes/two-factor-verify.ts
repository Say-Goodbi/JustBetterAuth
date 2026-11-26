import { z } from 'zod'
import { AuthError } from '../../core/errors'
import { jsonResponse } from '../../core/http'
import { ipKey, normalizeIp } from '../../core/rate-limit'
import { sessionCookie } from '../cookies'
import type { AuthRoute } from '../handler'
import { claimAttempt, destroyChallenge, readChallenge, takeChallenge } from '../mfa-challenge'
import { parseBody } from '../parse'
import { currentSession } from '../session-state'
import { checkSecondFactor } from '../two-factor'
import { toPublicSession, toPublicUser } from '../views'

export const VERIFY_IP_RULE = { name: 'mfa-verify:ip', limit: 20, windowSeconds: 5 * 60 }
export const VERIFY_USER_RULE = { name: 'mfa-verify:user', limit: 20, windowSeconds: 15 * 60 }

const verifyBody = z
  .object({
    challenge: z.string().max(256),
    code: z.string().max(32).optional(),
    backupCode: z.string().max(64).optional(),
  })
  .refine((body) => (body.code === undefined) !== (body.backupCode === undefined), {
    message: 'send exactly one of code and backupCode',
  })

/** Wrong answers per user per day before the account stops accepting any (a 6-digit code must not be guessable over weeks). */
export const MFA_DAILY_FAILURE_LIMIT = 50
const DAY_MS = 24 * 60 * 60 * 1000
const failuresKey = (userId: string, now: Date) =>
  `mfa-failures:${userId}:${Math.floor(now.getTime() / DAY_MS)}`

const dead = () => new AuthError('MFA_INVALID_CODE', undefined, { reason: 'challenge' })

/**
 * Turns a challenge plus a second-factor answer into a session. The challenge is single use and
 * dies after five wrong answers; a TOTP code or a backup code works once whatever happens next.
 */
export const verifyTwoFactor: AuthRoute = {
  method: 'POST',
  path: '/two-factor/verify',
  auth: 'none',
  summary: 'The second sign-in step: a TOTP or backup code',
  body: verifyBody,
  async handler(context) {
    const { deps } = context
    await deps.limiter.enforce(VERIFY_IP_RULE, ipKey(context.ip))
    const input = parseBody(verifyBody, await context.readBody())

    const challenge = await readChallenge(deps.kv, input.challenge)
    if (!challenge) throw dead()
    await deps.limiter.enforce(VERIFY_USER_RULE, challenge.userId)

    const failuresToday = Number(
      (await deps.kv.get(failuresKey(challenge.userId, deps.clock()))) ?? 0,
    )
    if (failuresToday >= MFA_DAILY_FAILURE_LIMIT) {
      deps.logger.log('warn', 'two_factor.daily_limit_reached', {})
      throw new AuthError('RATE_LIMITED', undefined, { retryAfterSeconds: 3600 })
    }

    const attempt = await claimAttempt(deps.kv, input.challenge)
    if (!attempt) throw dead()
    const factor = await checkSecondFactor(deps, challenge.userId, input)
    if (!factor) {
      await deps.kv.incr(failuresKey(challenge.userId, deps.clock()), DAY_MS)
      if (attempt.last) await destroyChallenge(deps.kv, input.challenge)
      throw new AuthError('MFA_INVALID_CODE')
    }
    // Used up here: of two answers to the same challenge at once, one gets the session.
    const taken = await takeChallenge(deps.kv, input.challenge)
    if (!taken) throw dead()

    const user = await deps.storage.users.byId(taken.userId)
    if (!user) throw dead()

    const held = await currentSession(deps, context.request.headers)
    if (held) {
      await deps.sessions.revoke(held.id)
      await deps.runHook('session.revoked', {
        userId: held.userId,
        sessionId: held.id,
        reason: 'sign_in',
      })
    }
    const issued = await deps.sessions.create({
      userId: user.id,
      amr: [
        taken.method === 'password' ? 'pwd' : taken.method,
        factor === 'totp' ? 'totp' : 'backup',
      ],
      ip: normalizeIp(context.ip),
      userAgent: context.userAgent,
      mfaVerified: true,
    })
    const publicUser = toPublicUser(user)
    await deps.runHook('session.created', {
      user: publicUser,
      session: toPublicSession(issued.session),
      method: 'mfa',
    })
    return jsonResponse(
      200,
      { user: publicUser, ...(taken.returnTo ? { returnTo: taken.returnTo } : {}) },
      [sessionCookie(deps, issued.token)],
    )
  },
}
