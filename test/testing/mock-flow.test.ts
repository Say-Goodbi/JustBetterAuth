import { describe, expect, it } from 'vitest'
import { AuthError } from '../../src/core/errors'
import { exchangeCode } from '../../src/oauth/token-exchange'
import { MOCK_ORIGIN } from '../../src/testing'
import { REDIRECT_URI, runFlow } from '../oauth/flow'

describe('code flow against the mock provider (OIDC)', () => {
  it('authorizes, exchanges the code and verifies the id_token', async () => {
    const flow = await runFlow({ user: { sub: 'u-9', email: 'grace@example.com', name: 'Grace' } })
    expect(flow.url.searchParams.get('code_challenge_method')).toBe('S256')
    expect(flow.callback).toMatchObject({ state: flow.state, iss: MOCK_ORIGIN })

    const tokens = await flow.tokens()
    expect(tokens.accessToken).toMatch(/^mock-at-/)
    expect(tokens.refreshToken).toMatch(/^mock-rt-/)
    expect(tokens.scopes).toEqual(['openid', 'email', 'profile'])
    expect(await flow.identity(tokens)).toEqual({
      accountId: 'u-9',
      email: 'grace@example.com',
      emailVerified: true,
      name: 'Grace',
      profile: {},
    })
  })

  it('does not trust an email the provider reports as unverified', async () => {
    const flow = await runFlow({ user: { sub: 'u-1', email: 'a@b.co', emailVerified: false } })
    expect((await flow.identity(await flow.tokens())).emailVerified).toBe(false)
  })

  it('works with HTTP Basic client authentication', async () => {
    const flow = await runFlow({ authMethod: 'client_secret_basic', clientSecret: 's:e/c+ret' })
    await expect(flow.tokens()).resolves.toMatchObject({ accessToken: expect.any(String) })
  })

  it('rejects a wrong client secret', async () => {
    const flow = await runFlow()
    const wrong = { ...flow.provider, client: { ...flow.provider.client, secret: 'nope' } }
    await expect(
      exchangeCode({
        provider: wrong,
        code: flow.callback.code,
        verifier: flow.pkce.verifier,
        redirectUri: REDIRECT_URI,
        requestedScopes: [],
        http: flow.mock.fetch,
      }),
    ).rejects.toMatchObject({
      code: 'OAUTH_PROVIDER_ERROR',
      details: { providerError: 'invalid_client' },
    })
  })

  it('enforces PKCE: a wrong verifier, or none, cannot redeem the code', async () => {
    const flow = await runFlow()
    const attempt = (verifier: string) =>
      exchangeCode({
        provider: flow.provider,
        code: flow.callback.code,
        verifier,
        redirectUri: REDIRECT_URI,
        requestedScopes: [],
        http: flow.mock.fetch,
      })
    await expect(attempt('x'.repeat(43))).rejects.toMatchObject({
      details: { providerError: 'invalid_grant' },
    })
    // the failed attempt consumed the code
    await expect(attempt(flow.pkce.verifier)).rejects.toMatchObject({
      details: { providerError: 'invalid_grant' },
    })
  })

  it('codes are single use and bound to the redirect URI', async () => {
    const flow = await runFlow()
    await flow.tokens()
    await expect(flow.tokens()).rejects.toMatchObject({
      details: { providerError: 'invalid_grant' },
    })

    const other = await runFlow()
    await expect(
      exchangeCode({
        provider: other.provider,
        code: other.callback.code,
        verifier: other.pkce.verifier,
        redirectUri: 'http://localhost:8080/elsewhere',
        requestedScopes: [],
        http: other.mock.fetch,
      }),
    ).rejects.toMatchObject({ details: { providerError: 'invalid_grant' } })
  })

  it.each([
    'wrongNonce',
    'expired',
    'algNone',
    'wrongIssuer',
    'wrongAudience',
    'badSignature',
  ] as const)('rejects an id_token with the fault %s', async (fault) => {
    const flow = await runFlow()
    flow.mock.knobs.idTokenFault = fault
    const error = await flow.identity(await flow.tokens()).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(AuthError)
    expect((error as AuthError).code).toBe('ID_TOKEN_INVALID')
  })

  it('reports the iss response parameter as configured', async () => {
    const present = await runFlow()
    expect(present.callback.iss).toBe(MOCK_ORIGIN)
    const omitted = await (async () => {
      const mock = await runFlow()
      mock.mock.knobs.issParameter = 'omitted'
      return mock.mock.authorize(mock.url)
    })()
    expect(omitted.iss).toBeUndefined()
  })

  it('refuses to authorize a request that breaks the rules, so a bug in the URL builder fails loudly', async () => {
    const flow = await runFlow()
    for (const [key, value] of [
      ['code_challenge_method', 'plain'],
      ['state', 'short'],
      ['response_type', 'token'],
    ] as const) {
      const url = new URL(flow.url)
      url.searchParams.set(key, value)
      expect(() => flow.mock.authorize(url), key).toThrow(/invalid authorization request/)
    }
    const noChallenge = new URL(flow.url)
    noChallenge.searchParams.delete('code_challenge')
    expect(() => flow.mock.authorize(noChallenge)).toThrow(/code_challenge/)
    const noNonce = new URL(flow.url)
    noNonce.searchParams.delete('nonce')
    expect(() => flow.mock.authorize(noNonce)).toThrow(/nonce/)
  })

  it('can fail the token call on demand', async () => {
    const flow = await runFlow()
    flow.mock.failNextTokenWith(503)
    await expect(flow.tokens()).rejects.toMatchObject({ code: 'PROVIDER_UNAVAILABLE' })
  })
})

describe('code flow against the mock provider (userinfo)', () => {
  it('reads the identity from the userinfo endpoint', async () => {
    const flow = await runFlow({
      kind: 'userinfo',
      user: { sub: 'gh-7', email: 'octo@example.com', name: 'Octo' },
    })
    expect(flow.url.searchParams.has('nonce')).toBe(false)
    const tokens = await flow.tokens()
    expect(tokens.idToken).toBeUndefined()
    expect(await flow.identity(tokens)).toMatchObject({
      accountId: 'gh-7',
      email: 'octo@example.com',
      emailVerified: true,
    })
    expect(flow.mock.calls.some((c) => c.kind === 'userinfo')).toBe(true)
  })
})

describe('mock provider refresh and revoke', () => {
  const refresh = (flow: Awaited<ReturnType<typeof runFlow>>, token: string) =>
    flow.mock.fetch(`${MOCK_ORIGIN}/token`, {
      method: 'POST',
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: token,
        client_id: 'mock-client',
        client_secret: 'mock-secret',
      }),
    })

  it('reuses the refresh token unless rotation is on, and then retires the old one', async () => {
    const plain = await runFlow()
    const first = await plain.tokens()
    const reply = (await (await refresh(plain, first.refreshToken!)).json()) as Record<
      string,
      string
    >
    expect(reply.refresh_token).toBeUndefined()
    expect((await refresh(plain, first.refreshToken!)).status).toBe(200)

    const rotating = await runFlow({ rotation: 'always' })
    const t = await rotating.tokens()
    const rotated = (await (await refresh(rotating, t.refreshToken!)).json()) as Record<
      string,
      string
    >
    expect(rotated.refresh_token).toMatch(/^mock-rt-/)
    expect((await refresh(rotating, t.refreshToken!)).status).toBe(400)
  })

  it('fails the next refresh on demand', async () => {
    const flow = await runFlow()
    const t = await flow.tokens()
    flow.mock.failNextRefreshWith('invalid_grant')
    expect((await refresh(flow, t.refreshToken!)).status).toBe(400)
    flow.mock.failNextRefreshWith(503)
    expect((await refresh(flow, t.refreshToken!)).status).toBe(503)
    expect((await refresh(flow, t.refreshToken!)).status).toBe(200)
  })

  it('revokes a token', async () => {
    const flow = await runFlow()
    const t = await flow.tokens()
    const request = flow.provider.revoke!.buildRequest(t.accessToken, 'access', flow.provider)
    await flow.mock.fetch(flow.provider.revoke!.url, request)
    expect(flow.mock.validAccessTokens()).not.toContain(t.accessToken)
    expect(flow.mock.calls.at(-1)).toMatchObject({
      kind: 'revoke',
      params: { token: t.accessToken },
    })
  })
})
