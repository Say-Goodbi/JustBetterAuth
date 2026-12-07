import { z } from 'zod'
import { AuthError } from '../../core/errors'
import { jsonResponse } from '../../core/http'
import { ipKey } from '../../core/rate-limit'
import { base64ToBytes, bytesToBase64, utf8 } from '../../crypto/encoding'
import { timingSafeEqual } from '../../crypto/hash'
import { randomToken } from '../../crypto/random'
import { parseRequestedScopes } from '../../oauth/authorize-url'
import { challengeFor } from '../../oauth/pkce'
import type { ExternalIdentity, TokenSet } from '../../oauth/provider'
import type { AuthRoute } from '../handler'
import { createChallenge } from '../mfa-challenge'
import { parseBody } from '../parse'
import type { Deps, RouteContext } from '../types'
import { toPublicAccount, toPublicUser } from '../views'
import { startSession, storeLinkedAccount } from './oauth'

export const OAUTH_EXCHANGE_RULE = { name: 'oauth-exchange:ip', limit: 30, windowSeconds: 60 }
export const NATIVE_LINK_RULE = { name: 'native-link:user', limit: 20, windowSeconds: 3600 }

/** A finished provider sign-in or link waiting for its app: one minute, one use. */
const HANDOFF_TTL_MS = 60_000
/** A link start URL, from the app to its system browser: two minutes, one use. */
const TICKET_TTL_MS = 120_000
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/
const handoffKey = (code: string) => `native-code:${code}`
const ticketKey = (ticket: string) => `native-link:${ticket}`

const target = { provider: z.string(), redirect: z.string(), codeChallenge: z.string() }
const handoffSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('login'), userId: z.string(), ...target }),
  z.object({
    kind: z.literal('link'),
    userId: z.string(),
    ...target,
    /** The provider's answer, sealed with the vault key: tokens never sit in the Kv in the clear. */
    sealed: z.string(),
    keyVersion: z.number(),
    sealedAt: z.number(),
  }),
])

const ticketSchema = z.object({
  userId: z.string(),
  ...target,
  scopes: z.string().optional(),
  selectAccount: z.boolean(),
})
export type LinkTicket = z.infer<typeof ticketSchema>

/** What a sealed link carries: the identity and tokens the provider gave. */
const pendingLinkSchema = z.object({
  identity: z.custom<ExternalIdentity>((value) => typeof value === 'object' && value !== null),
  tokens: z.custom<TokenSet>((value) => typeof value === 'object' && value !== null),
})
const sealRow = (userId: string) => ({ rowId: userId, column: 'native-link' })

async function storeHandoff(deps: Deps, handoff: z.infer<typeof handoffSchema>): Promise<string> {
  const code = randomToken(32)
  await deps.kv.set(handoffKey(code), JSON.stringify(handoff), HANDOFF_TTL_MS)
  return code
}

/** Stores a finished native sign-in; returns the code the app's redirect carries. */
export function createHandoff(
  deps: Deps,
  handoff: { userId: string; provider: string; redirect: string; codeChallenge: string },
): Promise<string> {
  return storeHandoff(deps, { kind: 'login', ...handoff })
}

/** Seals a finished native link until the app claims it; returns the code for the redirect. */
export async function createLinkHandoff(
  deps: Deps,
  input: {
    userId: string
    provider: string
    redirect: string
    codeChallenge: string
    identity: ExternalIdentity
    tokens: TokenSet
  },
): Promise<string> {
  const { identity, tokens, ...rest } = input
  const { ciphertext, keyVersion } = await deps.config.sealer.seal({
    ...sealRow(input.userId),
    plaintext: JSON.stringify({ identity, tokens }),
  })
  return storeHandoff(deps, {
    kind: 'link',
    ...rest,
    sealed: bytesToBase64(ciphertext),
    keyVersion,
    sealedAt: deps.clock().getTime(),
  })
}

/** Spends a link ticket; VALIDATION_ERROR when it is unknown, used or expired. */
export async function takeLinkTicket(deps: Deps, ticket: string): Promise<LinkTicket> {
  const raw = TOKEN_PATTERN.test(ticket) ? await deps.kv.getDel(ticketKey(ticket)) : null
  const parsed = raw === null ? undefined : ticketSchema.safeParse(JSON.parse(raw)).data
  if (!parsed) throw new AuthError('VALIDATION_ERROR')
  return parsed
}

const linkBody = z.object({
  redirect: z.string().max(2048),
  codeChallenge: z.string().max(128),
  scopes: z.string().max(2048).optional(),
  selectAccount: z.boolean().optional(),
})

/**
 * A native app starts a link: the system browser that will run the flow has no session, so the app
 * asks, with its bearer token, for a one-time start URL that names the user. The link itself only
 * happens at `/oauth/exchange`, with the app's verifier and session: a URL that leaks links nothing.
 */
export const nativeLinkStart: AuthRoute = {
  method: 'POST',
  path: '/oauth/:provider/native-link',
  auth: 'session',
  summary: 'Native apps: a one-time URL that starts linking a provider account in the browser',
  body: linkBody,
  async handler(context) {
    const { deps, state } = context
    await deps.limiter.enforce(NATIVE_LINK_RULE, state!.user.id)
    const provider = deps.providers.get(context.params.provider ?? '')
    if (!provider) throw new AuthError('NOT_FOUND')
    const input = parseBody(linkBody, await context.readBody())
    if (
      !deps.config.native.redirects.includes(input.redirect) ||
      !TOKEN_PATTERN.test(input.codeChallenge)
    ) {
      throw new AuthError('VALIDATION_ERROR')
    }
    // Refuse a malformed scope list now, not in the browser.
    parseRequestedScopes(input.scopes, provider.authorization.scopeSeparator ?? ' ')

    const ticket = randomToken(32)
    const record: LinkTicket = {
      userId: state!.user.id,
      provider: provider.id,
      redirect: input.redirect,
      codeChallenge: input.codeChallenge,
      ...(input.scopes ? { scopes: input.scopes } : {}),
      selectAccount: input.selectAccount ?? false,
    }
    await deps.kv.set(ticketKey(ticket), JSON.stringify(record), TICKET_TTL_MS)
    const url = new URL(
      `${deps.config.basePath}/oauth/${encodeURIComponent(provider.id)}/start`,
      deps.config.baseUrl,
    )
    url.searchParams.set('ticket', ticket)
    return jsonResponse(200, { url: url.toString() })
  },
}

const exchangeBody = z.object({
  code: z.string().max(128),
  codeVerifier: z.string().min(43).max(128),
})

/**
 * The app turns the code from its redirect into its result, proving with its PKCE verifier that
 * it is the app that started: another app registered for the same scheme may see the redirect,
 * but not the verifier. The code is spent by the first try, right or wrong.
 * - a sign-in answers a session token, or a two-step challenge;
 * - a link also needs the same user's bearer token, links the account and renews the session.
 */
export const oauthExchange: AuthRoute = {
  method: 'POST',
  path: '/oauth/exchange',
  auth: 'none',
  summary: "Native apps: exchange a provider sign-in's or link's code and PKCE verifier",
  body: exchangeBody,
  async handler(context) {
    const { deps } = context
    await deps.limiter.enforce(OAUTH_EXCHANGE_RULE, ipKey(context.ip))
    const input = parseBody(exchangeBody, await context.readBody())

    const raw = TOKEN_PATTERN.test(input.code) ? await deps.kv.getDel(handoffKey(input.code)) : null
    const handoff = raw === null ? undefined : handoffSchema.safeParse(JSON.parse(raw)).data
    if (!handoff) throw new AuthError('OAUTH_STATE_INVALID')
    const challenge = await challengeFor(input.codeVerifier)
    if (!timingSafeEqual(utf8(challenge), utf8(handoff.codeChallenge))) {
      throw new AuthError('OAUTH_STATE_INVALID')
    }
    const user = await deps.storage.users.byId(handoff.userId)
    if (!user) throw new AuthError('OAUTH_STATE_INVALID')

    if (handoff.kind === 'link') return finishLink(context, handoff)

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

async function finishLink(
  context: RouteContext,
  handoff: Extract<z.infer<typeof handoffSchema>, { kind: 'link' }>,
): Promise<Response> {
  const { deps, state } = context
  if (!state || state.user.id !== handoff.userId) throw new AuthError('OAUTH_STATE_INVALID')
  const opened = await deps.config.sealer.open({
    ...sealRow(handoff.userId),
    ciphertext: base64ToBytes(handoff.sealed),
    keyVersion: handoff.keyVersion,
  })
  const { identity, tokens } = pendingLinkSchema.parse(JSON.parse(opened))
  // The tokens waited up to a minute: their lifetime counts from the provider's answer.
  const waitedSeconds = Math.floor((deps.clock().getTime() - handoff.sealedAt) / 1000)
  const fresh: TokenSet =
    tokens.expiresInSeconds === undefined
      ? tokens
      : { ...tokens, expiresInSeconds: Math.max(0, tokens.expiresInSeconds - waitedSeconds) }

  const account = await storeLinkedAccount(deps, state.user.id, handoff.provider, identity, fresh)
  const issued = await deps.sessions.rotate(state.session)
  await deps.runHook('account.linked', {
    user: toPublicUser(state.user),
    account: toPublicAccount(account),
    intent: 'link',
  })
  return jsonResponse(200, { account: toPublicAccount(account), sessionToken: issued.token })
}
