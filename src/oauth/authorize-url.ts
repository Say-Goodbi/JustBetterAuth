import { AuthError, ConfigError } from '../core/errors'
import type { AuthorizationContext, OAuthProvider } from './provider'

/** Parameters the library sets itself. A provider's `params` can never change them. */
export const PROTECTED_PARAMS = [
  'response_type',
  'client_id',
  'redirect_uri',
  'scope',
  'state',
  'nonce',
  'code_challenge',
  'code_challenge_method',
  'response_mode',
  'request',
  'request_uri',
] as const

// RFC 6749 section 3.3: scope-token = 1*( %x21 / %x23-5B / %x5D-7E ): printable ASCII
// except space, double quote and backslash.
const SCOPE_TOKEN = /^[!#-\[\]-~]+$/
const MAX_SCOPES = 50

/** Scopes handed straight to `buildAuthorizationUrl` get the same check as ones parsed from a query. */
function assertScopeTokens(scopes: string[]): void {
  if (scopes.length > MAX_SCOPES) throw new AuthError('VALIDATION_ERROR', 'Too many scopes.')
  for (const scope of scopes) {
    if (!SCOPE_TOKEN.test(scope)) throw new AuthError('VALIDATION_ERROR', 'Invalid scope.')
  }
}

/** Validates scopes that came from a request (`?scopes=`). */
export function parseRequestedScopes(
  raw: string | null | undefined,
  separator: ' ' | ',',
): string[] {
  if (!raw) return []
  const scopes = raw.split(/[\s,]+/).filter((scope) => scope !== '')
  if (scopes.length > MAX_SCOPES) throw new AuthError('VALIDATION_ERROR', 'Too many scopes.')
  for (const scope of scopes) {
    if (!SCOPE_TOKEN.test(scope) || scope.includes(separator === ',' ? ',' : ' ')) {
      throw new AuthError('VALIDATION_ERROR', 'Invalid scope.')
    }
  }
  return scopes
}

export interface AuthorizeInput extends AuthorizationContext {
  provider: OAuthProvider
  redirectUri: string
  state: string
  codeChallenge: string
  /** OIDC providers only. */
  nonce?: string
  /** Scopes requested at start time, on top of the provider's defaults (incremental consent). */
  scopes?: string[]
}

/** The scope set sent to the provider and remembered for the token exchange. */
export function effectiveScopes(
  input: Pick<AuthorizeInput, 'provider' | 'scopes' | 'offline'>,
): string[] {
  const { provider } = input
  const offlineScopes = input.offline ? (provider.refresh.offlineRequest?.scopes ?? []) : []
  return [
    ...new Set([
      ...provider.authorization.defaultScopes,
      ...offlineScopes,
      ...(input.scopes ?? []),
    ]),
  ]
}

/** The URL the browser is sent to. PKCE S256 is always on; there is no option to turn it off. */
export function buildAuthorizationUrl(input: AuthorizeInput): URL {
  const { provider } = input
  if (provider.identity.kind === 'oidc' && !input.nonce) {
    throw new ConfigError(`provider "${provider.id}" is OIDC: a nonce is required`)
  }
  if (input.state === '') throw new ConfigError('state must not be empty')
  if (!/^[A-Za-z0-9_-]{43}$/.test(input.codeChallenge)) {
    throw new ConfigError('codeChallenge must be an S256 challenge (43 base64url characters)')
  }
  if (!/^https?:\/\//.test(input.redirectUri) || !URL.canParse(input.redirectUri)) {
    throw new ConfigError('redirectUri must be an http(s) URL')
  }
  assertScopeTokens(input.scopes ?? [])
  const separator = provider.authorization.scopeSeparator ?? ' '
  const url = new URL(provider.authorization.url)

  const own: Array<[string, string]> = [
    ['response_type', 'code'],
    ['client_id', provider.client.id],
    ['redirect_uri', input.redirectUri],
    ['scope', effectiveScopes(input).join(separator)],
    ['state', input.state],
    ['code_challenge', input.codeChallenge],
    ['code_challenge_method', 'S256'],
  ]
  if (input.nonce !== undefined) own.push(['nonce', input.nonce])

  const extra = {
    ...(input.offline ? provider.refresh.offlineRequest?.params : undefined),
    ...provider.authorization.params?.({
      intent: input.intent,
      selectAccount: input.selectAccount,
      offline: input.offline,
      ...(input.loginHint === undefined ? {} : { loginHint: input.loginHint }),
    }),
  }
  for (const key of Object.keys(extra)) {
    if ((PROTECTED_PARAMS as readonly string[]).includes(key.toLowerCase())) {
      throw new ConfigError(`provider "${provider.id}" tries to set the protected parameter ${key}`)
    }
  }

  for (const [key, value] of own) url.searchParams.set(key, value)
  for (const [key, value] of Object.entries(extra)) url.searchParams.set(key, value)
  return url
}
