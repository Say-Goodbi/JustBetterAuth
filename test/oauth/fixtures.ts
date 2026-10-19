import type { OAuthProvider } from '../../src/oauth/provider'

/** A minimal OIDC provider definition for unit tests; override what a test is about. */
export function makeProvider(overrides: Partial<OAuthProvider> = {}): OAuthProvider {
  return {
    id: 'acme',
    label: 'Acme',
    client: { id: 'client-1', secret: 'secret-1' },
    authorization: { url: 'https://idp.example/authorize', defaultScopes: ['openid', 'email'] },
    token: { url: 'https://idp.example/token', authMethod: 'client_secret_post', sendSecret: true },
    refresh: { supported: true, rotation: 'never', sendScope: false, offlineRequest: null },
    identity: {
      kind: 'oidc',
      jwksUri: 'https://idp.example/jwks',
      algorithms: ['RS256'],
      issuer: 'https://idp.example',
    },
    toIdentity: (raw) => {
      const claims = raw as Record<string, unknown>
      return { accountId: String(claims.sub), profile: {} }
    },
    emailTrust: (raw) => (raw as Record<string, unknown>).email_verified === true,
    ...overrides,
  }
}
