import { describe, expect, it } from 'vitest'
import { AuthError, ConfigError } from '../../src/core/errors'
import { buildAuthorizationUrl } from '../../src/oauth/authorize-url'
import { request } from '../../src/oauth/http'
import { verifyIdToken } from '../../src/oauth/id-token'
import { assertValidProvider } from '../../src/oauth/provider'
import { parseTokenResponse } from '../../src/oauth/token-exchange'
import { makeProvider } from './fixtures'
import { makeIdp } from './idp'

const base = {
  redirectUri: 'http://localhost:8080/api/auth/oauth/acme/callback',
  state: 'state-123',
  codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
  intent: 'login' as const,
  selectAccount: false,
  offline: false,
}

describe('outbound requests', () => {
  it('give up on a fetch that ignores the abort signal', async () => {
    const hang = (() => new Promise(() => {})) as never
    const error = await request(hang, 'https://x.example', {}, { timeoutMs: 50 }).catch(
      (e: unknown) => e,
    )
    expect(error).toMatchObject({ code: 'PROVIDER_UNAVAILABLE' })
  })

  it('give up on a body that never ends', async () => {
    const stream = new ReadableStream<Uint8Array>({ pull: () => new Promise(() => {}) })
    const http = (async () => new Response(stream)) as never
    const error = await request(http, 'https://x.example', {}, { timeoutMs: 50 }).catch(
      (e: unknown) => e,
    )
    expect(error).toMatchObject({ code: 'PROVIDER_UNAVAILABLE' })
  })
})

describe('token responses', () => {
  const provider = makeProvider()
  const ok = { access_token: 'at', token_type: 'Bearer' }

  it('an empty scope means nothing was granted, an absent one means what was asked for', () => {
    expect(parseTokenResponse(provider, { ...ok, scope: '' }, ['a', 'b']).scopes).toEqual([])
    expect(parseTokenResponse(provider, ok, ['a', 'b']).scopes).toEqual(['a', 'b'])
  })

  it('refuses a negative or non-numeric lifetime and clamps an absurd one to a year', () => {
    for (const expires_in of [-5, 'abc', Number.NaN, -1]) {
      expect(
        () => parseTokenResponse(provider, { ...ok, expires_in }, []),
        String(expires_in),
      ).toThrow(AuthError)
    }
    expect(
      parseTokenResponse(provider, { ...ok, expires_in: '99999999999999999999' }, [])
        .expiresInSeconds,
    ).toBe(365 * 24 * 3600)
    expect(parseTokenResponse(provider, { ...ok, expires_in: 3600.9 }, []).expiresInSeconds).toBe(
      3600,
    )
    expect(parseTokenResponse(provider, { ...ok, expires_in: 0 }, []).expiresInSeconds).toBe(0)
  })
})

describe('assertValidProvider', () => {
  it('turns unparsable URLs into ConfigError, and rejects credentials in a URL and blank client values', () => {
    const cases: Array<Parameters<typeof makeProvider>[0]> = [
      { token: { url: 'not a url', authMethod: 'client_secret_post', sendSecret: true } },
      {
        token: {
          url: 'https://user:pw@idp.example/token',
          authMethod: 'client_secret_post',
          sendSecret: true,
        },
      },
      {
        authorization: { url: 'https://idp.example/authorize', defaultScopes: [], issuer: 'nope' },
      },
      { client: { id: '  ', secret: 's' } },
      { client: { id: 'c', secret: '\t' } },
      { revoke: { url: 'http://idp.example/revoke', method: 'POST', buildRequest: () => ({}) } },
      {
        identity: {
          kind: 'oidc',
          jwksUri: 'https://idp.example/jwks',
          algorithms: ['RS256'],
          issuer: '',
        },
      },
    ]
    for (const overrides of cases) {
      expect(() => assertValidProvider(makeProvider(overrides)), JSON.stringify(overrides)).toThrow(
        ConfigError,
      )
    }
  })
})

describe('verifyIdToken (review fixes)', () => {
  it('refuses a provider that was never validated and lists a forbidden algorithm', async () => {
    const idp = await makeIdp()
    const provider = makeProvider({
      identity: {
        kind: 'oidc',
        jwksUri: 'https://idp.example/jwks',
        algorithms: ['RS256', 'HS256'],
        issuer: 'https://idp.example',
      },
    })
    const error = await verifyIdToken({ ...idp.input(await idp.sign()), provider }).catch(
      (e: unknown) => e as AuthError,
    )
    expect(error.details).toEqual({ reason: 'algorithm' })
  })

  it('requires iat, and refuses a token issued long ago or with an empty nonce', async () => {
    const idp = await makeIdp()
    const now = Math.floor(idp.clock.now().getTime() / 1000)
    const reason = async (promise: Promise<unknown>) =>
      ((await promise.catch((e: unknown) => e)) as AuthError).details?.reason
    expect(await reason(verifyIdToken(idp.input(await idp.sign({ iat: undefined }))))).toBe(
      'claims',
    )
    expect(
      await reason(verifyIdToken(idp.input(await idp.sign({ iat: now - 3600, exp: now + 300 })))),
    ).toBe('claims')
    await expect(
      verifyIdToken(idp.input(await idp.sign({ iat: now - 120 }))),
    ).resolves.toBeDefined()
    expect(
      await reason(verifyIdToken(idp.input(await idp.sign({ nonce: '' }), { nonce: '' }))),
    ).toBe('nonce')
  })
})

describe('buildAuthorizationUrl (review fixes)', () => {
  it('requires a nonce for OIDC providers, a real challenge, a state and a usable redirect URI', () => {
    const provider = makeProvider()
    expect(() => buildAuthorizationUrl({ ...base, provider })).toThrow(ConfigError)
    expect(() => buildAuthorizationUrl({ ...base, provider, nonce: 'n', state: '' })).toThrow(
      ConfigError,
    )
    expect(() =>
      buildAuthorizationUrl({ ...base, provider, nonce: 'n', codeChallenge: 'short' }),
    ).toThrow(ConfigError)
    expect(() =>
      buildAuthorizationUrl({ ...base, provider, nonce: 'n', redirectUri: 'javascript:alert(1)' }),
    ).toThrow(ConfigError)
    expect(() => buildAuthorizationUrl({ ...base, provider, nonce: 'n' })).not.toThrow()
  })

  it('validates scopes even when the caller skipped parseRequestedScopes', () => {
    expect(() =>
      buildAuthorizationUrl({
        ...base,
        provider: makeProvider(),
        nonce: 'n',
        scopes: ['openid admin'],
      }),
    ).toThrow(AuthError)
  })

  it('protects parameter names whatever their case, and the response channel', () => {
    for (const key of ['State', 'CODE_CHALLENGE', 'response_mode', 'request', 'request_uri']) {
      const provider = makeProvider({
        authorization: {
          url: 'https://idp.example/authorize',
          defaultScopes: [],
          params: () => ({ [key]: 'x' }),
        },
      })
      expect(() => buildAuthorizationUrl({ ...base, provider, nonce: 'n' }), key).toThrow(
        ConfigError,
      )
    }
  })
})
