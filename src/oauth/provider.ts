import { ConfigError } from '../core/errors'

export type Http = typeof fetch
export type Claims = Record<string, unknown>

/** What a token endpoint returned, normalized. Secrets: never log or return it. */
export interface TokenSet {
  accessToken: string
  refreshToken?: string
  expiresInSeconds?: number
  /** The grant the provider reports, or the requested scopes when it reports none. */
  scopes: string[]
  idToken?: string
}

export interface ExternalIdentity {
  /** Stable id at the provider: `sub` for OIDC, the numeric id for GitHub, `${tid}:${oid}` for Microsoft. */
  accountId: string
  email?: string
  /** The output of the provider's `emailTrust`, not the raw claim. */
  emailVerified: boolean
  name?: string
  image?: string
  /** Non-sensitive profile subset (avatar, handle). */
  profile: Record<string, unknown>
}

export interface AuthorizationContext {
  intent: 'login' | 'link'
  selectAccount: boolean
  /** The app needs to call the provider later: ask for a refresh token. */
  offline: boolean
  loginHint?: string
}

export interface OAuthProvider {
  id: string
  /** `false`: configured but switched off, as if it were not in `providers`. */
  enabled?: boolean
  label: string
  client: { id: string; secret: string }
  authorization: {
    url: string
    defaultScopes: string[]
    scopeSeparator?: ' ' | ','
    /** Extra query parameters. Cannot override the security parameters (see `PROTECTED_PARAMS`). */
    params?: (context: AuthorizationContext) => Record<string, string>
    /** RFC 9207: a response without `iss` is an error. */
    issParameterRequired?: boolean
    /** The `iss` response parameter must equal this when present. */
    issuer?: string
  }
  token: {
    url: string
    authMethod: 'client_secret_post' | 'client_secret_basic'
    /** False only where verified necessary; declared in the provider, never configurable. */
    sendSecret: boolean
    extraParams?: Record<string, string>
    /** A granted scope as the provider reports it, back to the name it was asked for under. */
    reportedScope?: (scope: string, requested: string[]) => string
  }
  refresh: {
    supported: boolean
    rotation: 'never' | 'sometimes' | 'always'
    sendScope: boolean
    offlineRequest: { params?: Record<string, string>; scopes?: string[] } | null
  }
  identity:
    | {
        kind: 'oidc'
        jwksUri: string
        algorithms: string[]
        /** Exact issuer, or a check on the verified claims (Microsoft: `tid` in the issuer). */
        issuer: string | ((claims: Claims) => boolean)
      }
    | { kind: 'userinfo'; fetch(tokens: TokenSet, http: Http): Promise<unknown> }
  toIdentity(raw: unknown): Omit<ExternalIdentity, 'emailVerified'>
  /** True only when the provider vouches that the user controls this email address. */
  emailTrust(raw: unknown): boolean
  revoke?: {
    url: string
    method: 'POST' | 'DELETE'
    buildRequest(token: string, kind: 'access' | 'refresh', provider: OAuthProvider): RequestInit
  }
}

/** The identity with `emailVerified` decided by the provider's own trust rule. */
export function identityOf(provider: OAuthProvider, raw: unknown): ExternalIdentity {
  return { ...provider.toIdentity(raw), emailVerified: provider.emailTrust(raw) }
}

export const FORBIDDEN_ALGORITHMS = /^(none|HS\d+)$/i

/** Throws ConfigError for a provider definition that would weaken a security rule. */
export function assertValidProvider(provider: OAuthProvider): void {
  const fail = (message: string): never => {
    throw new ConfigError(`provider "${provider.id}": ${message}`)
  }
  const httpsUrl = (value: string, what: string): void => {
    let url: URL
    try {
      url = new URL(value)
    } catch {
      return fail(`${what} is not a URL`)
    }
    if (url.protocol !== 'https:') fail(`${what} must be https`)
    if (url.username !== '' || url.password !== '') fail(`${what} must not contain credentials`)
  }

  if (!/^[a-z][a-z0-9_-]{0,31}$/.test(provider.id))
    fail('id must be lowercase letters, digits, - or _')
  if (provider.client.id.trim() === '' || provider.client.secret.trim() === '') {
    fail('client id and secret are required')
  }
  httpsUrl(provider.authorization.url, 'authorization.url')
  httpsUrl(provider.token.url, 'token.url')
  if (provider.authorization.issuer !== undefined)
    httpsUrl(provider.authorization.issuer, 'authorization.issuer')
  if (provider.revoke) httpsUrl(provider.revoke.url, 'revoke.url')
  if (provider.identity.kind === 'oidc') {
    httpsUrl(provider.identity.jwksUri, 'identity.jwksUri')
    if (provider.identity.issuer === '') fail('identity.issuer must not be empty')
    if (provider.identity.algorithms.length === 0) fail('identity.algorithms must not be empty')
    for (const algorithm of provider.identity.algorithms) {
      if (FORBIDDEN_ALGORITHMS.test(algorithm)) fail(`algorithm ${algorithm} is not allowed`)
    }
  }
}
