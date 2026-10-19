import { describe, expect, it } from 'vitest'
import { AuthError, ConfigError } from '../../src/core/errors'
import {
  buildAuthorizationUrl,
  effectiveScopes,
  parseRequestedScopes,
} from '../../src/oauth/authorize-url'
import { makeProvider } from './fixtures'

const base = {
  redirectUri: 'http://localhost:8080/api/auth/oauth/acme/callback',
  state: 'state-123',
  codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
  intent: 'login' as const,
  selectAccount: false,
  offline: false,
  nonce: 'nonce-0',
}

describe('buildAuthorizationUrl', () => {
  it('always sends S256 PKCE, state, the exact redirect URI and the default scopes', () => {
    const url = buildAuthorizationUrl({ ...base, provider: makeProvider(), nonce: 'nonce-1' })
    expect(url.origin + url.pathname).toBe('https://idp.example/authorize')
    expect(Object.fromEntries(url.searchParams)).toEqual({
      response_type: 'code',
      client_id: 'client-1',
      redirect_uri: base.redirectUri,
      scope: 'openid email',
      state: 'state-123',
      code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      code_challenge_method: 'S256',
      nonce: 'nonce-1',
    })
  })

  it('omits the nonce for providers that have no id_token', () => {
    const { nonce: _unused, ...withoutNonce } = base
    const provider = makeProvider({ identity: { kind: 'userinfo', fetch: async () => ({}) } })
    const url = buildAuthorizationUrl({ ...withoutNonce, provider })
    expect(url.searchParams.has('nonce')).toBe(false)
  })

  it('adds requested scopes once, using the provider separator', () => {
    const provider = makeProvider({
      authorization: {
        url: 'https://idp.example/authorize',
        defaultScopes: ['read:user'],
        scopeSeparator: ',',
      },
    })
    const url = buildAuthorizationUrl({ ...base, provider, scopes: ['repo', 'read:user'] })
    expect(url.searchParams.get('scope')).toBe('read:user,repo')
  })

  it('adds the offline scopes and parameters only when offline access is wanted', () => {
    const provider = makeProvider({
      refresh: {
        supported: true,
        rotation: 'always',
        sendScope: true,
        offlineRequest: { params: { access_type: 'offline' }, scopes: ['offline_access'] },
      },
    })
    expect(buildAuthorizationUrl({ ...base, provider }).searchParams.get('access_type')).toBeNull()
    const offline = buildAuthorizationUrl({ ...base, provider, offline: true })
    expect(offline.searchParams.get('access_type')).toBe('offline')
    expect(offline.searchParams.get('scope')).toBe('openid email offline_access')
  })

  it('passes the context to the provider parameters, which are added after the library ones', () => {
    const provider = makeProvider({
      authorization: {
        url: 'https://idp.example/authorize',
        defaultScopes: [],
        params: (c) => ({
          prompt: c.selectAccount ? 'select_account' : 'none',
          hint: c.loginHint ?? '',
        }),
      },
    })
    const url = buildAuthorizationUrl({
      ...base,
      provider,
      selectAccount: true,
      loginHint: 'ada@example.com',
    })
    expect(url.searchParams.get('prompt')).toBe('select_account')
    expect(url.searchParams.get('hint')).toBe('ada@example.com')
  })

  it('refuses a provider that tries to change a security parameter', () => {
    for (const key of [
      'state',
      'code_challenge',
      'code_challenge_method',
      'redirect_uri',
      'client_id',
      'scope',
      'nonce',
      'response_type',
    ]) {
      const provider = makeProvider({
        authorization: {
          url: 'https://idp.example/authorize',
          defaultScopes: [],
          params: () => ({ [key]: 'x' }),
        },
      })
      expect(() => buildAuthorizationUrl({ ...base, provider }), key).toThrow(ConfigError)
    }
  })

  it('encodes values that contain URL syntax', () => {
    const url = buildAuthorizationUrl({ ...base, provider: makeProvider(), state: 'a&b=c#d' })
    expect(url.searchParams.get('state')).toBe('a&b=c#d')
    expect(url.search).not.toContain('a&b')
  })
})

describe('effectiveScopes', () => {
  it('is the union without duplicates, defaults first', () => {
    expect(
      effectiveScopes({ provider: makeProvider(), scopes: ['x', 'email', 'x'], offline: false }),
    ).toEqual(['openid', 'email', 'x'])
  })
})

describe('parseRequestedScopes', () => {
  it('splits on spaces and commas and ignores empties', () => {
    expect(parseRequestedScopes('a b,c  d', ' ')).toEqual(['a', 'b', 'c', 'd'])
    expect(parseRequestedScopes('', ' ')).toEqual([])
    expect(parseRequestedScopes(null, ' ')).toEqual([])
  })

  it('refuses characters that are not valid in a scope token, and too many scopes', () => {
    for (const bad of ['a"b', 'a\\b', 'café', 'a\u0000b']) {
      expect(() => parseRequestedScopes(bad, ' '), bad).toThrow(AuthError)
    }
    expect(() =>
      parseRequestedScopes(Array.from({ length: 51 }, (_, i) => `s${i}`).join(' '), ' '),
    ).toThrow(expect.objectContaining({ code: 'VALIDATION_ERROR' }))
  })
})
