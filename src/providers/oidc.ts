import { z } from 'zod'
import { ConfigError } from '../core/errors'
import { requestJson } from '../oauth/http'
import { assertValidProvider, type Claims, type Http, type OAuthProvider } from '../oauth/provider'

export interface OidcOptions {
  /** `false` leaves this provider out (its routes answer 404). Default true. */
  enabled?: boolean
  /** Lower-case letters, digits, `-` and `_`: becomes the route (`/oauth/<id>/start`). */
  id: string
  label: string
  /** The issuer's `.well-known/openid-configuration` URL (https). */
  discoveryUrl: string
  clientId: string
  clientSecret: string
  /** Added to `openid email profile`. */
  scopes?: string[]
  /** Which claim identifies the account. Default `sub`. */
  accountIdClaim?: string
  /**
   * Default: `email_verified === true`. Override only if your identity provider means something
   * else. DANGER: a trusted email is matched to an existing user and signs them in. A rule that
   * trusts an address the user could choose (open registration, a multi-tenant issuer) is an account
   * takeover. A rule that throws counts as "not trusted".
   */
  emailTrust?: (claims: Claims) => boolean
  /** Used for the discovery request. Default: global `fetch`. */
  fetch?: Http
}

const discoverySchema = z.object({
  issuer: z.string().min(1),
  authorization_endpoint: z.string().min(1),
  token_endpoint: z.string().min(1),
  jwks_uri: z.string().min(1),
  revocation_endpoint: z.string().nullish(),
  code_challenge_methods_supported: z.array(z.string()).nullish(),
  id_token_signing_alg_values_supported: z.array(z.string()).nullish(),
  token_endpoint_auth_methods_supported: z.array(z.string()).nullish(),
})

function safeTrust(rule: (claims: Claims) => boolean, claims: Claims): boolean {
  try {
    return rule(claims) === true
  } catch {
    return false
  }
}

/** Algorithms we accept for id_tokens: asymmetric only (never `none`, never `HS*`). */
const ALLOWED_ALGORITHMS = ['RS256', 'PS256', 'ES256', 'EdDSA']
/** Claims a person or an administrator can change: identity must not follow them. */
const MUTABLE_CLAIMS = new Set([
  'email',
  'preferred_username',
  'name',
  'nickname',
  'given_name',
  'family_name',
])
const CLAIM_NAME = /^[A-Za-z0-9_.:-]{1,64}$/

/**
 * A provider for any OpenID Connect issuer (Keycloak, Auth0, Okta, Entra B2C...), configured from
 * its discovery document. It is `async` because the document is fetched when you create the
 * provider (at server start), not on every request. It refuses an issuer that cannot do what this
 * library never skips: PKCE with S256, https endpoints, an asymmetric id_token signature and
 * client authentication it can perform.
 */
export async function oidc(options: OidcOptions): Promise<OAuthProvider> {
  const fail = (message: string): never => {
    throw new ConfigError(`oidc "${options.id}": ${message}`)
  }
  const accountIdClaim = options.accountIdClaim ?? 'sub'
  if (!CLAIM_NAME.test(accountIdClaim)) fail('accountIdClaim is not a claim name')
  if (MUTABLE_CLAIMS.has(accountIdClaim)) {
    fail(
      `accountIdClaim "${accountIdClaim}" can be changed by the user: use an immutable, unique id such as sub`,
    )
  }
  if (!URL.canParse(options.discoveryUrl) || new URL(options.discoveryUrl).protocol !== 'https:') {
    fail('discoveryUrl must be an https URL')
  }

  let json: unknown
  try {
    const response = await requestJson(
      options.fetch ?? ((input, init) => fetch(input, init)),
      options.discoveryUrl,
      {
        headers: { accept: 'application/json' },
      },
    )
    if (response.status !== 200) fail(`discovery answered ${response.status}`)
    json = response.json
  } catch (error) {
    if (error instanceof ConfigError) throw error
    return fail('discovery document could not be fetched')
  }
  const parsed = discoverySchema.safeParse(json)
  if (!parsed.success) return fail('discovery document is missing required fields')
  const doc = parsed.data

  // OIDC Discovery 4.3: the issuer in the document must be the one the document was fetched for.
  // The issuer's trailing slash is optional in the URL (Auth0 uses one), and the document's own
  // spelling is kept exactly, because that is what the id_token `iss` will carry.
  const expectedIssuer = options.discoveryUrl.replace(
    /\/\.well-known\/openid-configuration\/?$/,
    '',
  )
  if (doc.issuer !== expectedIssuer && doc.issuer !== `${expectedIssuer}/`) {
    fail('the discovery document names a different issuer than its URL')
  }

  if (!doc.code_challenge_methods_supported?.includes('S256')) {
    fail('the issuer does not support PKCE with S256')
  }
  const algorithms = (doc.id_token_signing_alg_values_supported ?? ['RS256']).filter((a) =>
    ALLOWED_ALGORITHMS.includes(a),
  )
  if (algorithms.length === 0) fail('the issuer signs id_tokens with no algorithm we accept')

  const methods = doc.token_endpoint_auth_methods_supported ?? ['client_secret_basic']
  const authMethod = methods.includes('client_secret_basic')
    ? 'client_secret_basic'
    : methods.includes('client_secret_post')
      ? 'client_secret_post'
      : fail('the issuer offers no client authentication method we support')

  const trust = options.emailTrust ?? ((claims: Claims) => claims.email_verified === true)

  const provider: OAuthProvider = {
    ...(options.enabled === false ? { enabled: false } : {}),
    id: options.id,
    label: options.label,
    client: { id: options.clientId, secret: options.clientSecret },
    authorization: {
      url: doc.authorization_endpoint,
      defaultScopes: ['openid', 'email', 'profile', ...(options.scopes ?? [])],
      issuer: doc.issuer,
      params: (context) => ({
        ...(context.selectAccount ? { prompt: 'select_account' } : {}),
        ...(context.loginHint ? { login_hint: context.loginHint } : {}),
      }),
    },
    token: { url: doc.token_endpoint, authMethod, sendSecret: true },
    refresh: { supported: true, rotation: 'sometimes', sendScope: false, offlineRequest: null },
    identity: { kind: 'oidc', jwksUri: doc.jwks_uri, algorithms, issuer: doc.issuer },
    toIdentity(raw) {
      const claims = raw as Claims
      const id = claims[accountIdClaim]
      return {
        accountId:
          typeof id === 'string'
            ? id
            : typeof id === 'number' && Number.isSafeInteger(id)
              ? String(id)
              : '',
        ...(typeof claims.email === 'string' ? { email: claims.email } : {}),
        ...(typeof claims.name === 'string' ? { name: claims.name } : {}),
        ...(typeof claims.picture === 'string' ? { image: claims.picture } : {}),
        profile: typeof claims.picture === 'string' ? { picture: claims.picture } : {},
      }
    },
    emailTrust: (raw) => {
      const claims = raw as Claims
      return typeof claims.email === 'string' && safeTrust(trust, claims)
    },
    ...(doc.revocation_endpoint
      ? {
          revoke: {
            url: doc.revocation_endpoint,
            method: 'POST' as const,
            buildRequest: (token: string, kind: 'access' | 'refresh', self: OAuthProvider) => {
              const body = new URLSearchParams({
                token,
                token_type_hint: kind === 'refresh' ? 'refresh_token' : 'access_token',
              })
              const headers: Record<string, string> = {
                'content-type': 'application/x-www-form-urlencoded',
              }
              if (self.token.authMethod === 'client_secret_basic') {
                const encode = (value: string) => encodeURIComponent(value).replace(/%20/g, '+')
                headers.authorization = `Basic ${btoa(`${encode(self.client.id)}:${encode(self.client.secret)}`)}`
              } else {
                body.set('client_id', self.client.id)
                body.set('client_secret', self.client.secret)
              }
              return { method: 'POST', headers, body }
            },
          },
        }
      : {}),
  }
  assertValidProvider(provider)
  return provider
}
