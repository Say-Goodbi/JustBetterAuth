import { assertValidProvider, type Claims, type OAuthProvider } from '../oauth/provider'

export interface LinkedinOptions {
  /** `false` leaves this provider out (its routes answer 404). Default true. */
  enabled?: boolean
  clientId: string
  clientSecret: string
}

/**
 * LinkedIn "Sign In with LinkedIn using OpenID Connect": sign-in only. Everything else LinkedIn
 * offers needs partner programs, so there are no data scopes and no refresh. Identity is `sub`; the
 * email is trusted only when the id_token says `email_verified` is `true`.
 */
export function linkedin(options: LinkedinOptions): OAuthProvider {
  const provider: OAuthProvider = {
    ...(options.enabled === false ? { enabled: false } : {}),
    id: 'linkedin',
    label: 'LinkedIn',
    client: { id: options.clientId, secret: options.clientSecret },
    authorization: {
      url: 'https://www.linkedin.com/oauth/v2/authorization',
      defaultScopes: ['openid', 'profile', 'email'],
      issuer: 'https://www.linkedin.com/oauth',
    },
    token: {
      url: 'https://www.linkedin.com/oauth/v2/accessToken',
      authMethod: 'client_secret_post',
      sendSecret: true,
    },
    refresh: { supported: false, rotation: 'never', sendScope: false, offlineRequest: null },
    identity: {
      kind: 'oidc',
      jwksUri: 'https://www.linkedin.com/oauth/openid/jwks',
      algorithms: ['RS256'],
      issuer: 'https://www.linkedin.com/oauth',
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
      url: 'https://www.linkedin.com/oauth/v2/revoke',
      method: 'POST',
      buildRequest: (token, _kind, self) => ({
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          token,
          client_id: self.client.id,
          client_secret: self.client.secret,
        }),
      }),
    },
  }
  assertValidProvider(provider)
  return provider
}
