import { z } from 'zod'
import { normalizeEmail } from '../../core/email'
import { AuthError } from '../../core/errors'
import { jsonResponse } from '../../core/http'
import { ipKey, normalizeIp } from '../../core/rate-limit'
import { normalizePassword } from '../../password/policy'
import { clearSessionCookie, sessionAnswer } from '../cookies'
import type { AuthRoute } from '../handler'
import { parseBody } from '../parse'
import { createChallenge } from '../mfa-challenge'
import { currentSession } from '../session-state'
import { toPublicSession, toPublicUser } from '../views'

const body = z.object({ email: z.string().max(320), password: z.string().max(1024) })

// High enough for people sharing one address (carrier-grade NAT, a school, an office): the
// per-account wrong-password limits below carry most of the protection.
export const SIGN_IN_IP_RULE = { name: 'sign-in:ip', limit: 30, windowSeconds: 15 * 60 }
/**
 * Wrong passwords for one account from one client address. Keyed on both, so a stranger who only
 * knows the address cannot lock its owner out: they only use up their own bucket.
 */
export const SIGN_IN_EMAIL_IP_RULE = { name: 'sign-in:email-ip', limit: 5, windowSeconds: 15 * 60 }
/** Wrong passwords for one account from all addresses: caps guessing spread over many clients. */
export const SIGN_IN_EMAIL_RULE = { name: 'sign-in:email', limit: 30, windowSeconds: 3600 }

export const signIn: AuthRoute = {
  method: 'POST',
  path: '/sign-in/email',
  auth: 'none',
  summary: 'Sign in with email and password (may ask for the second step)',
  body: body,
  async handler(context) {
    const { deps } = context
    await deps.limiter.enforce(SIGN_IN_IP_RULE, ipKey(context.ip))

    const input = parseBody(body, await context.readBody())
    let email: string
    try {
      email = normalizeEmail(input.email)
    } catch {
      await deps.verifier.verify(null, input.password) // same work as an unknown address
      throw new AuthError('INVALID_CREDENTIALS')
    }
    // Only wrong passwords count against the account, so the owner signing in uses up nothing.
    const emailIpKey = `${email}|${ipKey(context.ip)}`
    await deps.limiter.check(SIGN_IN_EMAIL_IP_RULE, emailIpKey)
    await deps.limiter.check(SIGN_IN_EMAIL_RULE, email)

    const user = await deps.storage.users.byEmail(email)
    const valid = await deps.verifier.verify(user?.passwordHash ?? null, input.password)
    if (!user || !valid) {
      await deps.limiter.hit(SIGN_IN_EMAIL_IP_RULE, emailIpKey)
      await deps.limiter.hit(SIGN_IN_EMAIL_RULE, email)
      throw new AuthError('INVALID_CREDENTIALS')
    }
    if (deps.config.emailPassword.requireEmailVerification && user.emailVerifiedAt === null) {
      throw new AuthError('EMAIL_NOT_VERIFIED')
    }
    if (user.passwordHash && deps.hasher.needsRehash(user.passwordHash)) {
      try {
        await deps.storage.users.update(user.id, {
          passwordHash: await deps.hasher.hash(normalizePassword(input.password)),
          updatedAt: deps.clock(),
        })
      } catch (error) {
        deps.logger.log('warn', 'password.rehash_failed', { name: (error as Error).name })
      }
    }

    // The password was right, but a user with a second factor gets no session yet: only a
    // short-lived, single-use challenge that `/two-factor/verify` turns into one.
    if (user.twoFactorEnabled) {
      const challenge = await createChallenge(
        deps.kv,
        { userId: user.id, method: 'password' },
        deps.clock(),
        deps.config.twoFactor.challengeTtlSeconds * 1000,
      )
      return jsonResponse(200, { twoFactorRequired: true, challenge })
    }

    // A new login never keeps an old token alive (session fixation).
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
      amr: ['pwd'],
      ip: normalizeIp(context.ip),
      userAgent: context.userAgent,
      mfaVerified: true,
    })
    const publicUser = toPublicUser(user)
    await deps.runHook('session.created', {
      user: publicUser,
      session: toPublicSession(issued.session),
      method: 'password',
    })
    return sessionAnswer(context, { user: publicUser }, issued.token)
  },
}
