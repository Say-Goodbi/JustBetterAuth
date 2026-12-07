import { assertValidProvider, type Claims, type OAuthProvider } from '../oauth/provider'

export interface GoogleOptions {
  /** `false` leaves this provider out (its routes answer 404). Default true. */
  enabled?: boolean
  clientId: string
  clientSecret: string
  /** Added to `openid email profile`. */
  scopes?: string[]
}

const ISSUERS = new Set(['https://accounts.google.com', 'accounts.google.com'])

/**
 * Google. Identity is the id_token `sub` (never the email). A refresh token is only returned
 * with `access_type=offline`, and only on consent, so offline access asks for `prompt=consent`.
 */
export function google(options: GoogleOptions): OAuthProvider {
  const provider: OAuthProvider = {
    ...(options.enabled === false ? { enabled: false } : {}),
    id: 'google',
    label: 'Google',
    client: { id: options.clientId, secret: options.clientSecret },
    authorization: {
      url: 'https://accounts.google.com/o/oauth2/v2/auth',
      defaultScopes: ['openid', 'email', 'profile', ...(options.scopes ?? [])],
      issuer: 'https://accounts.google.com',
      params(context) {
        const prompt = [
          ...(context.selectAccount ? ['select_account'] : []),
          ...(context.offline ? ['consent'] : []),
        ]
        return {
          ...(prompt.length > 0 ? { prompt: prompt.join(' ') } : {}),
          ...(context.intent === 'link' ? { include_granted_scopes: 'true' } : {}),
          ...(context.loginHint ? { login_hint: context.loginHint } : {}),
        }
      },
    },
    token: {
      url: 'https://oauth2.googleapis.com/token',
      authMethod: 'client_secret_post',
      sendSecret: true,
    },
    // Refresh answers carry no new refresh token: the old one stays valid.
    refresh: {
      supported: true,
      rotation: 'never',
      sendScope: false,
      offlineRequest: { params: { access_type: 'offline' } },
    },
    identity: {
      kind: 'oidc',
      jwksUri: 'https://www.googleapis.com/oauth2/v3/certs',
      algorithms: ['RS256'],
      issuer: (claims: Claims) => typeof claims.iss === 'string' && ISSUERS.has(claims.iss),
    },
    toIdentity(raw) {
      const claims = raw as Claims
      return {
        accountId: String(claims.sub),
        ...(typeof claims.email === 'string' ? { email: claims.email } : {}),
        ...(typeof claims.name === 'string' ? { name: claims.name } : {}),
        ...(typeof claims.picture === 'string' ? { image: claims.picture } : {}),
        profile: typeof claims.picture === 'string' ? { picture: claims.picture } : {},
      }
    },
    emailTrust: (raw) => {
      const claims = raw as Claims
      return typeof claims.email === 'string' && claims.email_verified === true
    },
    revoke: {
      url: 'https://oauth2.googleapis.com/revoke',
      method: 'POST',
      buildRequest: (token) => ({
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token }),
      }),
    },
  }
  assertValidProvider(provider)
  return provider
}
