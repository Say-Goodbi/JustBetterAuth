import { z } from 'zod'
import { AuthError } from '../../core/errors'
import { ipKey, normalizeIp } from '../../core/rate-limit'
import { normalizeEmail } from '../../core/email'
import { randomToken, uuidv7 } from '../../crypto/random'
import {
  buildAuthorizationUrl,
  effectiveScopes,
  parseRequestedScopes,
} from '../../oauth/authorize-url'
import {
  addBindingToken,
  bindingTokensWithout,
  consumeFlow,
  createFlow,
  type Flow,
} from '../../oauth/flow-state'
import { verifyIdToken } from '../../oauth/id-token'
import { createPkce } from '../../oauth/pkce'
import {
  identityOf,
  type ExternalIdentity,
  type OAuthProvider,
  type TokenSet,
} from '../../oauth/provider'
import { exchangeCode, providerErrorCode } from '../../oauth/token-exchange'
import { sanitizeReturnTo } from '../../oauth/return-to'
import { readCookie, serializeClearCookie, serializeSessionCookie } from '../../session/cookie'
import { StorageError, type Account, type User } from '../../storage/types'
import { sessionCookie } from '../cookies'
import { createChallenge } from '../mfa-challenge'
import { createHandoff, createLinkHandoff, takeLinkTicket } from './native'
import type { AuthRoute } from '../handler'
import { cleanIdentity, newAccount, sealTokens } from '../oauth-accounts'
import { parseBody } from '../parse'
import type { Deps, RouteContext } from '../types'
import { toPublicAccount, toPublicSession, toPublicUser } from '../views'
import { currentSession } from '../session-state'

export const OAUTH_START_RULE = { name: 'oauth-start:ip', limit: 30, windowSeconds: 60 }
export const OAUTH_CALLBACK_RULE = { name: 'oauth-callback:ip', limit: 30, windowSeconds: 60 }

const FLOW_COOKIE = 'jba_flow'

const flowCookieName = (deps: Deps) =>
  deps.config.secureCookies ? `__Host-${FLOW_COOKIE}` : FLOW_COOKIE

/** The flow cookie holding these binding tokens, or clearing it when there are none left. */
function flowCookie(deps: Deps, tokens: string[]): string {
  const flags = { secure: deps.config.secureCookies }
  return tokens.length === 0
    ? serializeClearCookie(flowCookieName(deps), flags)
    : serializeSessionCookie(
        flowCookieName(deps),
        tokens.join('.'),
        deps.config.oauth.flowTtlSeconds,
        flags,
      )
}

const startQuery = z.object({
  intent: z.enum(['login', 'link']).default('login'),
  scopes: z.string().max(2048).optional(),
  returnTo: z.string().max(2048).optional(),
  loginHint: z.string().max(320).optional(),
  selectAccount: z.enum(['true', 'false']).default('false'),
  /** A native app's sign-in: where to hand the result (one of `native.redirects`). */
  redirect: z.string().max(2048).optional(),
  /** The app's own PKCE challenge (S256), checked when it exchanges the code. */
  codeChallenge: z.string().max(128).optional(),
  /** A native app's link: the one-time ticket from `POST /oauth/:provider/native-link`. */
  ticket: z.string().max(128).optional(),
})

const CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43}$/

/**
 * The native part of a start, or undefined for a web sign-in. A wrong one is the app's mistake,
 * not the user's: answered as an error, never redirected to an address that is not on the list.
 */
function nativeTarget(
  deps: Deps,
  query: z.infer<typeof startQuery>,
): Flow['native'] | undefined {
  if (query.redirect === undefined && query.codeChallenge === undefined) return undefined
  const valid =
    deps.config.native.enabled &&
    query.intent === 'login' &&
    query.redirect !== undefined &&
    deps.config.native.redirects.includes(query.redirect) &&
    CHALLENGE_PATTERN.test(query.codeChallenge ?? '')
  if (!valid) throw new AuthError('VALIDATION_ERROR')
  return { redirect: query.redirect!, codeChallenge: query.codeChallenge! }
}

const redirectUriFor = (deps: Deps, provider: OAuthProvider) =>
  `${deps.config.baseUrl}${deps.config.basePath}/oauth/${provider.id}/callback`

function redirect(location: string, cookies: string[] = []): Response {
  // The second-factor page address carries a challenge id: nothing may leak it through a Referer.
  const headers = new Headers({
    location,
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
  })
  for (const cookie of cookies) headers.append('set-cookie', cookie)
  return new Response(null, { status: 302, headers })
}

function providerOf(deps: Deps, id: string | undefined): OAuthProvider {
  const provider = id === undefined ? undefined : deps.providers.get(id)
  if (!provider) throw new AuthError('NOT_FOUND')
  return provider
}

/**
 * Begins a flow: stores the PKCE verifier, nonce and intent under a fresh `state` in the Kv, gives
 * the browser a flow cookie that binds the flow to it, and sends it to the provider. `link` needs
 * a signed-in user with a recent login.
 */
export const oauthStart: AuthRoute = {
  method: 'GET',
  path: '/oauth/:provider/start',
  auth: 'none',
  summary: 'Start an OAuth sign-in or account link (redirects to the provider)',
  query: startQuery,
  async handler(context) {
    const { deps, state } = context
    await deps.limiter.enforce(OAUTH_START_RULE, ipKey(context.ip))
    const provider = providerOf(deps, context.params.provider)
    const parsed = parseBody(startQuery, Object.fromEntries(context.url.searchParams))
    // A native link runs in the system browser, which has no session: the ticket names the user.
    const ticket = parsed.ticket === undefined ? undefined : await takeLinkTicket(deps, parsed.ticket)
    if (ticket && ticket.provider !== provider.id) throw new AuthError('VALIDATION_ERROR')
    const query = ticket
      ? {
          ...parsed,
          intent: 'link' as const,
          scopes: ticket.scopes,
          selectAccount: ticket.selectAccount ? ('true' as const) : ('false' as const),
        }
      : parsed
    const native = ticket
      ? { redirect: ticket.redirect, codeChallenge: ticket.codeChallenge }
      : nativeTarget(deps, query)

    // Linking needs a session, not a recent sign-in: a linked account only carries data, and making
    // it a way to sign in (`isLoginIdentity`) asks for a recent sign-in on its own.
    if (query.intent === 'link' && !deps.config.accountLinking.enabled) {
      throw new AuthError('NOT_FOUND')
    }
    if (query.intent === 'link' && !ticket) {
      // The start is a browser navigation: send a refusal to the error page, not a JSON body.
      if (!state) {
        const errorUrl = new URL(deps.config.pages.error, deps.config.baseUrl)
        errorUrl.searchParams.set('code', 'UNAUTHENTICATED')
        errorUrl.searchParams.set('returnTo', sanitizeReturnTo(query.returnTo))
        return redirect(errorUrl.toString())
      }
    }
    const scopes = parseRequestedScopes(query.scopes, provider.authorization.scopeSeparator ?? ' ')
    const pkce = await createPkce()
    const nonce = provider.identity.kind === 'oidc' ? randomToken(32) : undefined
    const offline = query.intent === 'link'

    const { state: flowState, bindingToken } = await createFlow(
      deps.kv,
      {
        provider: provider.id,
        verifier: pkce.verifier,
        ...(nonce ? { nonce } : {}),
        intent: query.intent,
        ...(query.intent === 'link' ? { userId: ticket?.userId ?? state!.user.id } : {}),
        scopes,
        returnTo: sanitizeReturnTo(query.returnTo),
        ...(query.loginHint ? { loginHint: query.loginHint } : {}),
        ...(native ? { native } : {}),
      },
      deps.clock(),
      deps.config.oauth.flowTtlSeconds * 1000,
    )

    const url = buildAuthorizationUrl({
      provider,
      redirectUri: redirectUriFor(deps, provider),
      state: flowState,
      codeChallenge: pkce.challenge,
      ...(nonce ? { nonce } : {}),
      intent: query.intent,
      selectAccount: query.selectAccount === 'true',
      offline,
      scopes,
      ...(query.loginHint ? { loginHint: query.loginHint } : {}),
    })
    // Added to the flows already under way in this browser (other tabs), not in place of them.
    const held = readCookie(context.request.headers.get('cookie'), flowCookieName(deps))
    return redirect(url.toString(), [flowCookie(deps, [addBindingToken(held, bindingToken)])])
  },
}

const callbackQuery = z.object({
  code: z.string().max(2048).optional(),
  state: z.string().max(256).optional(),
  iss: z.string().max(512).optional(),
  error: z.string().max(256).optional(),
})

/** The browser comes back here from the provider; whatever happens, it ends as a redirect. */
export const oauthCallback: AuthRoute = {
  method: 'GET',
  path: '/oauth/:provider/callback',
  auth: 'none',
  summary: "The provider's redirect back; signs in or links, then redirects",
  query: callbackQuery,
  async handler(context) {
    const { deps } = context
    // Set once this callback's flow is spent: the cookie then keeps only the other tabs' flows.
    // Until then (an unknown or forged state) the cookie is left alone.
    const flowCookies: string[] = []
    let nativeRedirect: string | undefined
    try {
      const result = await completeCallback(context, (cookie, flow) => {
        flowCookies.push(cookie)
        nativeRedirect = flow.native?.redirect
      })
      return redirect(result.location ?? `${deps.config.baseUrl}${result.returnTo}`, [
        ...result.cookies,
        ...flowCookies,
      ])
    } catch (error) {
      const code = error instanceof AuthError ? error.code : 'INTERNAL'
      if (!(error instanceof AuthError)) {
        deps.logger.log('error', 'oauth.callback_failed', {
          name: error instanceof Error ? error.name : typeof error,
        })
      } else if (typeof error.details?.providerError === 'string') {
        // The error page shows a generic message; the provider's code (sanitized, never a token) is what an operator needs.
        deps.logger.log('warn', 'oauth.provider_refused', {
          provider: context.params.provider,
          providerError: error.details.providerError,
        })
      }
      // A native sign-in reports back to the app, which has no web error page.
      if (nativeRedirect) {
        const appUrl = new URL(nativeRedirect)
        appUrl.searchParams.set('error', code)
        return redirect(appUrl.toString(), flowCookies)
      }
      const errorUrl = new URL(deps.config.pages.error, deps.config.baseUrl)
      errorUrl.searchParams.set('code', code)
      return redirect(errorUrl.toString(), flowCookies)
    }
  },
}

interface CallbackResult {
  returnTo: string
  /** Where to send the browser instead of `returnTo` (the second-factor page). */
  location?: string
  cookies: string[]
}

async function completeCallback(
  context: RouteContext,
  onFlowSpent: (cookie: string, flow: Flow) => void,
): Promise<CallbackResult> {
  const { deps } = context
  await deps.limiter.enforce(OAUTH_CALLBACK_RULE, ipKey(context.ip))
  const query = parseBody(callbackQuery, Object.fromEntries(context.url.searchParams))

  // The state is spent first, whatever else is wrong with the request.
  const held = readCookie(context.request.headers.get('cookie'), flowCookieName(deps))
  const flow = await consumeFlow(deps.kv, query.state ?? null, held)
  onFlowSpent(flowCookie(deps, await bindingTokensWithout(held, flow)), flow)
  const provider = providerOf(deps, context.params.provider)
  if (provider.id !== flow.provider) throw new AuthError('OAUTH_STATE_INVALID')

  if (query.error !== undefined) {
    throw new AuthError('OAUTH_PROVIDER_ERROR', undefined, {
      providerError: providerErrorCode({ error: query.error }) ?? 'unknown',
    })
  }
  checkIssuer(provider, query.iss)
  if (!query.code) {
    throw new AuthError('OAUTH_PROVIDER_ERROR', undefined, { providerError: 'invalid_response' })
  }

  const tokens = await exchangeCode({
    provider,
    code: query.code,
    verifier: flow.verifier,
    redirectUri: redirectUriFor(deps, provider),
    requestedScopes: effectiveScopes({
      provider,
      scopes: flow.scopes,
      offline: flow.intent === 'link',
    }),
    http: deps.http,
  })
  const identity = await resolveIdentity(deps, provider, flow, tokens)

  await authorize(deps, provider, identity, flow.intent)
  return flow.intent === 'link'
    ? linkAccount(context, provider, flow, identity, tokens)
    : signInWithAccount(context, provider, flow, identity, tokens)
}

/** RFC 9207: a response that names another issuer than the one we sent the user to is a mix-up attack. */
function checkIssuer(provider: OAuthProvider, iss: string | undefined): void {
  const expected = provider.authorization.issuer
  if (iss === undefined) {
    if (provider.authorization.issParameterRequired) throw new AuthError('OAUTH_ISS_MISMATCH')
    return
  }
  if (expected !== undefined && iss !== expected) throw new AuthError('OAUTH_ISS_MISMATCH')
}

async function resolveIdentity(
  deps: Deps,
  provider: OAuthProvider,
  flow: Flow,
  tokens: TokenSet,
): Promise<ExternalIdentity> {
  if (provider.identity.kind === 'oidc') {
    if (!tokens.idToken || !flow.nonce)
      throw new AuthError('ID_TOKEN_INVALID', undefined, { reason: 'malformed' })
    const claims = await verifyIdToken({
      provider,
      idToken: tokens.idToken,
      nonce: flow.nonce,
      accessToken: tokens.accessToken,
      jwks: deps.jwks,
      clock: deps.clock,
    })
    return cleanIdentity(identityOf(provider, claims))
  }
  return cleanIdentity(identityOf(provider, await provider.identity.fetch(tokens, deps.http)))
}

/** The app's veto (`authorize.signIn`) runs before anything is created or changed. */
async function authorize(
  deps: Deps,
  provider: OAuthProvider,
  identity: ExternalIdentity,
  intent: 'login' | 'link',
): Promise<void> {
  const hook = deps.hooks['authorize.signIn']
  if (!hook) return
  const { profile: _profile, ...visible } = identity
  try {
    await hook({ identity: visible, provider: provider.id, intent })
  } catch (error) {
    if (error instanceof AuthError) throw error
    throw new AuthError('SIGN_IN_REFUSED')
  }
}

/** Signs `user` in after a provider sign-in; returns the new session token. */
export async function startSession(
  context: RouteContext,
  user: User,
  provider: OAuthProvider | { id: string },
): Promise<string> {
  const { deps } = context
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
    amr: [`oauth:${provider.id}`],
    ip: normalizeIp(context.ip),
    userAgent: context.userAgent,
    // The identity provider owns multi-factor for social sign-in.
    mfaVerified: true,
  })
  await deps.runHook('session.created', {
    user: toPublicUser(user),
    session: toPublicSession(issued.session),
    method: 'oauth',
  })
  return issued.token
}

/**
 * Sign-in decision order (api.md), first match wins:
 * 1. a login-identity account for (provider, accountId): that user;
 * 2. a data-only account for it: refuse (ACCOUNT_NOT_LOGIN_IDENTITY);
 * 3. no account, a trusted email that matches an existing user: link it as their login identity
 *    (with the takeover guard when that user's email was never verified);
 * 4. no account, an untrusted email that matches an existing user: refuse (EMAIL_EXISTS_UNTRUSTED);
 * 5. otherwise a new user with a new login-identity account.
 */
/**
 * A sign-in brings a working token set. It replaces the stored one when it grants at least the same
 * scopes, or when the stored one is dead (`needs_reauth`), so signing in again repairs a lost
 * connection. A narrower grant (a sign-in does not ask again for the extra scopes a link added) is
 * dropped while the stored set still works. A dead set's refresh token is not carried over.
 */
async function keepSignInTokens(deps: Deps, account: Account, tokens: TokenSet): Promise<void> {
  const dead = account.status === 'needs_reauth'
  if (!dead && !account.scopes.every((scope) => tokens.scopes.includes(scope))) return
  const sealed = await sealTokens(deps, account.id, tokens, dead ? undefined : account)
  await deps.storage.accounts.update(account.id, {
    ...sealed,
    status: 'active',
    updatedAt: deps.clock(),
  })
}

async function signInWithAccount(
  context: RouteContext,
  provider: OAuthProvider,
  flow: Flow,
  identity: ExternalIdentity,
  tokens: TokenSet,
): Promise<CallbackResult> {
  const { deps } = context
  const existing = await deps.storage.accounts.byProvider(provider.id, identity.accountId)
  let user: User
  if (existing) {
    if (!existing.isLoginIdentity) throw new AuthError('ACCOUNT_NOT_LOGIN_IDENTITY')
    const found = await deps.storage.users.byId(existing.userId)
    if (!found) throw new AuthError('ACCOUNT_NOT_FOUND')
    user = found
    await keepSignInTokens(deps, existing, tokens)
  } else {
    user = await loginWithNewAccount(deps, provider, identity, tokens)
  }
  // A native app gets a one-time code; the session (or the second step) comes with the exchange.
  if (flow.native) {
    const code = await createHandoff(deps, { userId: user.id, provider: provider.id, ...flow.native })
    const appUrl = new URL(flow.native.redirect)
    appUrl.searchParams.set('code', code)
    return { returnTo: flow.returnTo, location: appUrl.toString(), cookies: [] }
  }
  // The provider normally owns multi-factor for social sign-in. An app can ask for ours as well.
  if (deps.config.twoFactor.applyToOAuthSignIn && user.twoFactorEnabled) {
    const challenge = await createChallenge(
      deps.kv,
      { userId: user.id, method: `oauth:${provider.id}`, returnTo: flow.returnTo },
      deps.clock(),
      deps.config.twoFactor.challengeTtlSeconds * 1000,
    )
    const page = new URL(deps.config.pages.twoFactor, deps.config.baseUrl)
    page.searchParams.set('challenge', challenge)
    return { returnTo: flow.returnTo, location: page.toString(), cookies: [] }
  }
  const token = await startSession(context, user, provider)
  return { returnTo: flow.returnTo, cookies: [sessionCookie(deps, token)[1]] }
}

async function loginWithNewAccount(
  deps: Deps,
  provider: OAuthProvider,
  identity: ExternalIdentity,
  tokens: TokenSet,
): Promise<User> {
  if (!identity.email) {
    throw new AuthError('OAUTH_PROVIDER_ERROR', undefined, { providerError: 'email_required' })
  }
  const email = normalizeEmail(identity.email)
  const existing = await deps.storage.users.byEmail(email)
  if (!existing) {
    // Invite-only: a provider signs in existing users only.
    if (!deps.config.signUp.enabled) throw new AuthError('SIGN_IN_REFUSED')
    return createUserWithAccount(deps, provider, identity, tokens, email)
  }
  // Matching by email is only safe when the provider vouches for the address.
  if (!identity.emailVerified) throw new AuthError('EMAIL_EXISTS_UNTRUSTED')
  // A user who protects their account with a second factor is not linked behind their back: they
  // sign in the usual way, then link on purpose.
  // (On an account whose address was never verified, the second factor is the squatter's: the guard removes it.)
  if (existing.twoFactorEnabled && existing.emailVerifiedAt !== null) {
    throw new AuthError('EMAIL_EXISTS_UNTRUSTED')
  }
  return autoLink(deps, provider, existing, identity, tokens)
}

/** The user a concurrent request just signed up (or linked) for this very provider account, if any. */
async function winnerOf(
  deps: Deps,
  provider: OAuthProvider,
  identity: ExternalIdentity,
): Promise<User | null> {
  const account = await deps.storage.accounts.byProvider(provider.id, identity.accountId)
  return account?.isLoginIdentity ? deps.storage.users.byId(account.userId) : null
}

async function createUserWithAccount(
  deps: Deps,
  provider: OAuthProvider,
  identity: ExternalIdentity,
  tokens: TokenSet,
  email: string,
): Promise<User> {
  const now = deps.clock()
  const user: User = {
    id: uuidv7(now.getTime()),
    email,
    emailVerifiedAt: identity.emailVerified ? now : null,
    name: identity.name ?? null,
    image: identity.image ?? null,
    passwordHash: null,
    twoFactorEnabled: false,
    createdAt: now,
    updatedAt: now,
  }
  const account = await newAccount(deps, {
    userId: user.id,
    provider: provider.id,
    identity,
    tokens,
    isLoginIdentity: true,
  })
  try {
    await deps.storage.transaction(async (tx) => {
      await tx.users.create(user)
      await tx.accounts.create(account)
    })
  } catch (error) {
    if (!(error instanceof StorageError && error.code === 'conflict')) throw error
    // Another request for the same person got there first: sign in as the winner if that is what
    // happened, otherwise the address belongs to somebody else.
    const winner = await winnerOf(deps, provider, identity)
    if (winner) return winner
    throw new AuthError('EMAIL_EXISTS_UNTRUSTED')
  }
  await deps.runHook('user.created', { user: toPublicUser(user) })
  await deps.runHook('account.linked', {
    user: toPublicUser(user),
    account: toPublicAccount(account),
    intent: 'login',
  })
  return user
}

/**
 * Links a trusted-email identity to the existing user with that address. If that user never
 * verified the address, someone else may have registered it with a password they know (pre-account
 * takeover): the provider has now proven who owns the address, so the password is dropped, every
 * session and every pending emailed link is revoked, and the address becomes verified. The
 * rightful owner can set a password through the reset flow.
 */
async function autoLink(
  deps: Deps,
  provider: OAuthProvider,
  existing: User,
  identity: ExternalIdentity,
  tokens: TokenSet,
): Promise<User> {
  const account = await newAccount(deps, {
    userId: existing.id,
    provider: provider.id,
    identity,
    tokens,
    isLoginIdentity: true,
  })
  const takeover = existing.emailVerifiedAt === null
  const now = deps.clock()
  let user = existing
  try {
    user = await deps.storage.transaction(async (tx) => {
      let current = existing
      if (takeover) {
        // Whoever registered the address may have more than a password: accounts they linked
        // (through a provider that did not vouch for it) would let them back in. They all go, and
        // so does anything they wrote into the profile.
        for (const other of await tx.accounts.listByUser(existing.id)) {
          await tx.accounts.delete(other.id)
        }
        current = await tx.users.update(existing.id, {
          passwordHash: null,
          twoFactorEnabled: false,
          emailVerifiedAt: now,
          name: identity.name ?? null,
          image: identity.image ?? null,
          updatedAt: now,
        })
        await tx.sessions.deleteByUser(existing.id)
        await tx.verifications.deleteByUser(existing.id)
        // Anything the squatter set up as a second factor goes too.
        await tx.twoFactor.delete(existing.id)
        await tx.backupCodes.replaceAll(existing.id, [])
      }
      await tx.accounts.create(account)
      return current
    })
  } catch (error) {
    // The user already has another sign-in account for this provider, or this one was just claimed.
    if (!(error instanceof StorageError && error.code === 'conflict')) throw error
    // A concurrent sign-in for this same account may have linked it a moment ago: that is a success.
    const winner = await winnerOf(deps, provider, identity)
    if (winner?.id === existing.id) return winner
    throw new AuthError('ACCOUNT_NOT_LOGIN_IDENTITY')
  }
  await deps.runHook('account.linked', {
    user: toPublicUser(user),
    account: toPublicAccount(account),
    intent: 'login',
  })
  return user
}

/**
 * `intent=link`: adds the account to the signed-in user, who must be the one that started the flow. Linking again replaces the stored tokens and scopes and
 * clears `needs_reauth`; an account that belongs to another user is refused. The session gets a new
 * token (a privilege change).
 */
async function linkAccount(
  context: RouteContext,
  provider: OAuthProvider,
  flow: Flow,
  identity: ExternalIdentity,
  tokens: TokenSet,
): Promise<CallbackResult> {
  const { deps, state } = context
  // Native: nothing is linked until the app proves, at the exchange, that it started this.
  if (flow.native) {
    const code = await createLinkHandoff(deps, {
      userId: flow.userId!,
      provider: provider.id,
      ...flow.native,
      identity,
      tokens,
    })
    const appUrl = new URL(flow.native.redirect)
    appUrl.searchParams.set('code', code)
    return { returnTo: flow.returnTo, location: appUrl.toString(), cookies: [] }
  }
  if (!state) throw new AuthError('UNAUTHENTICATED')
  if (state.user.id !== flow.userId) throw new AuthError('OAUTH_STATE_INVALID')

  const account = await storeLinkedAccount(deps, state.user.id, provider.id, identity, tokens)
  const issued = await deps.sessions.rotate(state.session)
  await deps.runHook('account.linked', {
    user: toPublicUser(state.user),
    account: toPublicAccount(account),
    intent: 'link',
  })
  return { returnTo: flow.returnTo, cookies: [sessionCookie(deps, issued.token)[1]] }
}

/** Adds the provider account to `userId`, or refreshes it when it is already theirs. */
export async function storeLinkedAccount(
  deps: Deps,
  userId: string,
  providerId: string,
  identity: ExternalIdentity,
  tokens: TokenSet,
): Promise<Account> {
  const existing = await deps.storage.accounts.byProvider(providerId, identity.accountId)
  let account: Account
  if (existing) {
    if (existing.userId !== userId) throw new AuthError('ACCOUNT_OWNED_BY_OTHER_USER')
    const sealed = await sealTokens(deps, existing.id, tokens, existing)
    account = await deps.storage.accounts.update(existing.id, {
      ...sealed,
      email: identity.email ?? null,
      emailTrusted: identity.emailVerified,
      profile: identity.profile,
      status: 'active',
      updatedAt: deps.clock(),
    })
  } else {
    account = await newAccount(deps, {
      userId,
      provider: providerId,
      identity,
      tokens,
      isLoginIdentity: false,
    })
    try {
      account = await deps.storage.accounts.create(account)
    } catch (error) {
      if (error instanceof StorageError && error.code === 'conflict')
        throw new AuthError('ACCOUNT_OWNED_BY_OTHER_USER')
      throw error
    }
  }
  return account
}
