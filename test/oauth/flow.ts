import { createMemoryKv } from '../../src/adapters/memory'
import { buildAuthorizationUrl } from '../../src/oauth/authorize-url'
import { exchangeCode } from '../../src/oauth/token-exchange'
import { verifyIdToken } from '../../src/oauth/id-token'
import { createJwksSource } from '../../src/oauth/jwks'
import { createPkce } from '../../src/oauth/pkce'
import { identityOf } from '../../src/oauth/provider'
import { randomToken } from '../../src/crypto/random'
import { createMockProvider, type MockProviderOptions, type MockUser } from '../../src/testing'

export const REDIRECT_URI = 'http://localhost:8080/api/auth/oauth/mock/callback'

/** Runs the whole code flow against the mock the way the library's routes will, step by step. */
export async function runFlow(
  options: MockProviderOptions & { user?: MockUser; scopes?: string[]; offline?: boolean } = {},
) {
  const mock = await createMockProvider(options)
  const { provider } = mock
  const kv = createMemoryKv()
  const jwks = createJwksSource({ kv, http: mock.fetch })
  const pkce = await createPkce()
  const state = randomToken(32)
  const nonce = provider.identity.kind === 'oidc' ? randomToken(32) : undefined

  const url = buildAuthorizationUrl({
    provider,
    redirectUri: REDIRECT_URI,
    state,
    codeChallenge: pkce.challenge,
    ...(nonce ? { nonce } : {}),
    intent: 'login',
    selectAccount: false,
    offline: options.offline ?? false,
    ...(options.scopes ? { scopes: options.scopes } : {}),
  })
  const callback = mock.authorize(url, options.user)
  const requestedScopes = (url.searchParams.get('scope') ?? '').split(' ')

  const tokens = () =>
    exchangeCode({
      provider,
      code: callback.code,
      verifier: pkce.verifier,
      redirectUri: REDIRECT_URI,
      requestedScopes,
      http: mock.fetch,
    })

  async function identity(tokenSet: Awaited<ReturnType<typeof tokens>>) {
    if (provider.identity.kind === 'oidc') {
      const claims = await verifyIdToken({
        provider,
        idToken: tokenSet.idToken!,
        nonce: nonce!,
        accessToken: tokenSet.accessToken,
        jwks,
        clock: () => new Date(),
      })
      return identityOf(provider, claims)
    }
    return identityOf(provider, await provider.identity.fetch(tokenSet, mock.fetch))
  }

  return { mock, provider, url, callback, pkce, state, nonce, tokens, identity, jwks }
}
