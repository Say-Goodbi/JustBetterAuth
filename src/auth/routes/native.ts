import { z } from 'zod'
import { AuthError } from '../../core/errors'
import { jsonResponse } from '../../core/http'
import { ipKey } from '../../core/rate-limit'
import { utf8 } from '../../crypto/encoding'
import { timingSafeEqual } from '../../crypto/hash'
import { randomToken } from '../../crypto/random'
import { challengeFor } from '../../oauth/pkce'
import type { AuthRoute } from '../handler'
import { createChallenge } from '../mfa-challenge'
import { parseBody } from '../parse'
import type { Deps } from '../types'
import { toPublicUser } from '../views'
import { startSession } from './oauth'

export const OAUTH_EXCHANGE_RULE = { name: 'oauth-exchange:ip', limit: 30, windowSeconds: 60 }

/** A finished provider sign-in waiting for its app: one minute, one use. */
const HANDOFF_TTL_MS = 60_000
const CODE_PATTERN = /^[A-Za-z0-9_-]{43}$/
const key = (code: string) => `native-code:${code}`

const handoffSchema = z.object({
  userId: z.string(),
  provider: z.string(),
  redirect: z.string(),
  codeChallenge: z.string(),
})
type Handoff = z.infer<typeof handoffSchema>

/** Stores a finished native sign-in; returns the code the app's redirect carries. */
export async function createHandoff(deps: Deps, handoff: Handoff): Promise<string> {
  const code = randomToken(32)
  await deps.kv.set(key(code), JSON.stringify(handoff), HANDOFF_TTL_MS)
  return code
}

const body = z.object({
  code: z.string().max(128),
  codeVerifier: z.string().min(43).max(128),
})

/**
 * The app turns the code from its redirect into a session token, proving with its PKCE verifier
 * that it is the app that started the sign-in: another app registered for the same scheme may
 * see the redirect, but not the verifier. The code is spent by the first try, right or wrong.
 */
export const oauthExchange: AuthRoute = {
  method: 'POST',
  path: '/oauth/exchange',
  auth: 'none',
  summary: "Native apps: exchange a provider sign-in's code and PKCE verifier for a session token",
  body,
  async handler(context) {
    const { deps } = context
    await deps.limiter.enforce(OAUTH_EXCHANGE_RULE, ipKey(context.ip))
    const input = parseBody(body, await context.readBody())

    const raw = CODE_PATTERN.test(input.code) ? await deps.kv.getDel(key(input.code)) : null
    const handoff = raw === null ? null : handoffSchema.safeParse(JSON.parse(raw)).data
    if (!handoff) throw new AuthError('OAUTH_STATE_INVALID')
    const challenge = await challengeFor(input.codeVerifier)
    if (!timingSafeEqual(utf8(challenge), utf8(handoff.codeChallenge))) {
      throw new AuthError('OAUTH_STATE_INVALID')
    }
    const user = await deps.storage.users.byId(handoff.userId)
    if (!user) throw new AuthError('OAUTH_STATE_INVALID')

    if (deps.config.twoFactor.applyToOAuthSignIn && user.twoFactorEnabled) {
      const mfa = await createChallenge(
        deps.kv,
        { userId: user.id, method: `oauth:${handoff.provider}` },
        deps.clock(),
      )
      return jsonResponse(200, { twoFactorRequired: true, challenge: mfa })
    }
    const sessionToken = await startSession(context, user, { id: handoff.provider })
    return jsonResponse(200, { user: toPublicUser(user), sessionToken })
  },
}
