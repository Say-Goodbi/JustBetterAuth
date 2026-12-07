import { AuthError, ConfigError } from '../core/errors'
import { assertValidProvider, type Claims, type OAuthProvider } from '../oauth/provider'

export interface MicrosoftOptions {
  /** `false` leaves this provider out (its routes answer 404). Default true. */
  enabled?: boolean
  clientId: string
  clientSecret: string
  /**
   * `common` (work, school and personal accounts), `organizations`, `consumers`, a tenant id
   * (GUID) or a verified domain. Default `common`.
   */
  tenant?: string
  /** Added to `openid profile email offline_access`, for example `Calendars.Read`. */
  scopes?: string[]
}

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const MULTI_TENANT = new Set(['common', 'organizations', 'consumers'])
const DOMAIN = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i
/** The tenant id of every personal Microsoft account. */
const PERSONAL_TENANT = '9188040d-6c67-4c5b-b112-36a304b66dad'
const AUTHORITY = 'https://login.microsoftonline.com'

const text = (value: unknown) => (typeof value === 'string' && value !== '' ? value : undefined)

/**
 * Microsoft identity platform (Entra ID), v2 endpoints.
 *
 * - Identity is `${tid}:${oid}`. `sub` is per application and `email` is mutable text the tenant
 *   admin or the user can change ("nOAuth"), so neither identifies anybody.
 * - The email is trusted only when the optional claim `xms_edov` (email domain owner verified) is
 *   configured on the app registration and is `true`.
 * - The id_token issuer is `https://login.microsoftonline.com/{tid}/v2.0` with the `tid` taken from
 *   the token itself; for a single-tenant app that `tid` must be the configured tenant.
 * - Refresh tokens rotate on every use and the `scope` must be sent when refreshing.
 * - There is no revocation endpoint: unlinking forgets the tokens and the user removes the grant
 *   at https://myapps.microsoft.com.
 */
export function microsoft(options: MicrosoftOptions): OAuthProvider {
  const tenant = options.tenant ?? 'common'
  if (!MULTI_TENANT.has(tenant) && !GUID.test(tenant) && !DOMAIN.test(tenant)) {
    throw new ConfigError(
      `microsoft: tenant "${tenant}" is not common, organizations, consumers, a tenant id or a domain`,
    )
  }
  const pinnedTenant = GUID.test(tenant) ? tenant.toLowerCase() : undefined
  const kind = tenant.toLowerCase()
  const keysTenant = MULTI_TENANT.has(tenant) ? 'common' : tenant

  const provider: OAuthProvider = {
    ...(options.enabled === false ? { enabled: false } : {}),
    id: 'microsoft',
    label: 'Microsoft',
    client: { id: options.clientId, secret: options.clientSecret },
    authorization: {
      url: `${AUTHORITY}/${tenant}/oauth2/v2.0/authorize`,
      defaultScopes: ['openid', 'profile', 'email', 'offline_access', ...(options.scopes ?? [])],
      params(context) {
        return {
          ...(context.selectAccount ? { prompt: 'select_account' } : {}),
          ...(context.loginHint ? { login_hint: context.loginHint } : {}),
        }
      },
    },
    token: {
      url: `${AUTHORITY}/${tenant}/oauth2/v2.0/token`,
      authMethod: 'client_secret_post',
      sendSecret: true,
      // Entra reports Graph scopes with the resource ("https://graph.microsoft.com/mail.read"), in
      // any case: they are stored under the bare names asked for, which widgets require.
      reportedScope: (scope, requested) => {
        const bare = scope.replace(/^https:\/\/graph\.microsoft\.com\//i, '')
        return requested.find((r) => r.toLowerCase() === bare.toLowerCase()) ?? bare
      },
    },
    refresh: {
      supported: true,
      rotation: 'always',
      sendScope: true,
      offlineRequest: { scopes: ['offline_access'] },
    },
    identity: {
      kind: 'oidc',
      jwksUri: `${AUTHORITY}/${keysTenant}/discovery/v2.0/keys`,
      algorithms: ['RS256'],
      issuer: (claims: Claims) => {
        const tid = text(claims.tid)
        if (!tid || !GUID.test(tid)) return false
        if (pinnedTenant && tid.toLowerCase() !== pinnedTenant) return false
        // `consumers` is personal accounts only, `organizations` is everything else.
        const personal = tid.toLowerCase() === PERSONAL_TENANT
        if (kind === 'consumers' && !personal) return false
        if (kind === 'organizations' && personal) return false
        return claims.iss === `${AUTHORITY}/${tid}/v2.0`
      },
    },
    toIdentity(raw) {
      const claims = raw as Claims
      const tid = text(claims.tid)
      const oid = text(claims.oid)
      if (!tid || !oid) throw new AuthError('ID_TOKEN_INVALID', undefined, { reason: 'claims' })
      const email = text(claims.email)
      const name = text(claims.name)
      return {
        accountId: `${tid.toLowerCase()}:${oid.toLowerCase()}`,
        ...(email ? { email } : {}),
        ...(name ? { name } : {}),
        profile: { tenantId: tid.toLowerCase() },
      }
    },
    emailTrust: (raw) => {
      const claims = raw as Claims
      return text(claims.email) !== undefined && claims.xms_edov === true
    },
  }
  assertValidProvider(provider)
  return provider
}
