import { z } from 'zod'
import { normalizeEmail } from '../../core/email'
import { AuthError } from '../../core/errors'
import { jsonResponse } from '../../core/http'
import { ipKey } from '../../core/rate-limit'
import type { AuthRoute } from '../handler'
import { parseBody } from '../parse'
import { consumeToken, issueToken } from '../tokens'
import { verificationUrl } from './sign-up'

const sendBody = z.object({ email: z.string().max(320) })
const verifyBody = z.object({ token: z.string().min(1).max(200) })

export const SEND_IP_RULE = { name: 'email-send:ip', limit: 10, windowSeconds: 3600 }
export const SEND_ADDRESS_RULE = { name: 'email-send:address', limit: 3, windowSeconds: 3600 }
export const VERIFY_IP_RULE = { name: 'email-verify:ip', limit: 20, windowSeconds: 3600 }

/** Same answer whether or not the address exists or is already verified. */
export const sendVerification: AuthRoute = {
  method: 'POST',
  path: '/email/send-verification',
  auth: 'none',
  summary: 'Send the email verification link again',
  body: sendBody,
  async handler(context) {
    const { deps } = context
    await deps.limiter.enforce(SEND_IP_RULE, ipKey(context.ip))
    const email = normalizeEmail(parseBody(sendBody, await context.readBody()).email)
    await deps.limiter.enforce(SEND_ADDRESS_RULE, email)

    const user = await deps.storage.users.byEmail(email)
    if (user && user.emailVerifiedAt === null) {
      const issued = await issueToken(deps.storage, deps.clock, {
        userId: user.id,
        type: 'verify_email',
        ttlSeconds: deps.config.emailPassword.verificationTtlSeconds,
      })
      deps.sendEmail({
        type: 'verify_email',
        to: user.email,
        user: { id: user.id, ...(user.name ? { name: user.name } : {}) },
        url: verificationUrl(deps, issued.token),
        expiresAt: issued.expiresAt,
      })
    }
    return jsonResponse(200, { status: 'verification_sent' })
  },
}

export const verifyEmail: AuthRoute = {
  method: 'POST',
  path: '/email/verify',
  auth: 'none',
  summary: "Verify the email address with the link's token",
  body: verifyBody,
  async handler(context) {
    const { deps } = context
    await deps.limiter.enforce(VERIFY_IP_RULE, ipKey(context.ip))
    const { token } = parseBody(verifyBody, await context.readBody())

    // One transaction: if marking the user fails, the token is not left burned.
    const verified = await deps.storage.transaction(async (tx) => {
      const userId = await consumeToken(tx, deps.clock, token, 'verify_email')
      if (!userId) return false
      const user = await tx.users.byId(userId)
      if (user && user.emailVerifiedAt === null) {
        await tx.users.update(userId, { emailVerifiedAt: deps.clock(), updatedAt: deps.clock() })
      }
      await tx.verifications.deleteByUser(userId, 'verify_email')
      return true
    })
    if (!verified) throw new AuthError('TOKEN_INVALID')
    return jsonResponse(200, { status: 'verified' })
  },
}
