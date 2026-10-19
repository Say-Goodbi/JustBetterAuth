import { describe, expect, it, vi } from 'vitest'
import { buildAuthorizationUrl } from '../../src/oauth/authorize-url'
import { identityOf } from '../../src/oauth/provider'
import { exchangeCode } from '../../src/oauth/token-exchange'
import { spotify } from '../../src/providers'

const provider = spotify({
  clientId: 'cid',
  clientSecret: 'csecret',
  scopes: ['user-read-currently-playing'],
})
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })
const tokens = { accessToken: 'BQ-token', scopes: ['user-read-email'] }
const fetchProfile = async (response: Response) => {
  if (provider.identity.kind !== 'userinfo') throw new Error('userinfo expected')
  const http = vi.fn(async (_url: string | URL | Request, _init?: RequestInit) => response)
  return { raw: await provider.identity.fetch(tokens, http as never), http }
}

describe('spotify', () => {
  it('asks for user-read-email plus the configured scopes, and shows the account dialog on request', () => {
    const base = {
      provider,
      redirectUri: 'http://127.0.0.1:8080/cb',
      state: 's'.repeat(43),
      codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      intent: 'link' as const,
      offline: true,
    }
    const url = buildAuthorizationUrl({ ...base, selectAccount: true })
    expect(url.origin + url.pathname).toBe('https://accounts.spotify.com/authorize')
    expect(url.searchParams.get('scope')).toBe('user-read-email user-read-currently-playing')
    expect(url.searchParams.get('show_dialog')).toBe('true')
    expect(url.searchParams.has('nonce')).toBe(false)
    expect(
      buildAuthorizationUrl({ ...base, selectAccount: false }).searchParams.has('show_dialog'),
    ).toBe(false)
  })

  it('authenticates at the token endpoint with HTTP Basic and sends the PKCE verifier', async () => {
    const http = vi.fn(async (_url: string | URL | Request, _init?: RequestInit) =>
      json({
        access_token: 'at',
        token_type: 'Bearer',
        expires_in: 3600,
        refresh_token: 'rt',
        scope: 'user-read-email',
      }),
    )
    await exchangeCode({
      provider,
      code: 'c',
      verifier: 'v'.repeat(43),
      redirectUri: 'http://127.0.0.1:8080/cb',
      requestedScopes: [],
      http: http as never,
    })
    const init = http.mock.calls[0]![1]!
    expect(new Headers(init.headers).get('authorization')).toBe(`Basic ${btoa('cid:csecret')}`)
    const body = new URLSearchParams(init.body as URLSearchParams)
    expect(body.get('code_verifier')).toBe('v'.repeat(43))
    expect(body.has('client_secret')).toBe(false)
  })

  it('identifies by the Spotify user id, and never trusts the email', async () => {
    const { raw, http } = await fetchProfile(
      json({
        id: 'wizzler',
        display_name: 'JM Wizzler',
        email: 'ada@example.com',
        images: [{ url: 'https://i.scdn.co/a.jpg' }],
      }),
    )
    expect(identityOf(provider, raw)).toEqual({
      accountId: 'wizzler',
      email: 'ada@example.com',
      emailVerified: false,
      name: 'JM Wizzler',
      image: 'https://i.scdn.co/a.jpg',
      profile: { avatarUrl: 'https://i.scdn.co/a.jpg' },
    })
    expect(http.mock.calls[0]![0]).toBe('https://api.spotify.com/v1/me')
    expect((http.mock.calls[0]![1]!.headers as Record<string, string>).authorization).toBe(
      'Bearer BQ-token',
    )
    expect(provider.emailTrust({ id: 'x', email: 'a@b.co', email_verified: true })).toBe(false)
  })

  it('copes with a profile that has no email, name or image', async () => {
    const { raw } = await fetchProfile(json({ id: 'minimal' }))
    expect(identityOf(provider, raw)).toEqual({
      accountId: 'minimal',
      emailVerified: false,
      profile: {},
    })
  })

  it('reports an invalid profile and an outage differently', async () => {
    await expect(fetchProfile(json({ error: { status: 401 } }, 401))).rejects.toMatchObject({
      code: 'OAUTH_PROVIDER_ERROR',
    })
    await expect(fetchProfile(json({ id: '' }))).rejects.toMatchObject({
      code: 'OAUTH_PROVIDER_ERROR',
    })
    await expect(fetchProfile(json({}, 503))).rejects.toMatchObject({
      code: 'PROVIDER_UNAVAILABLE',
    })
  })

  it('refreshes (a new refresh token only sometimes), and has no revoke endpoint', () => {
    expect(provider.refresh).toMatchObject({ supported: true, rotation: 'sometimes' })
    expect(provider.revoke).toBeUndefined()
  })
})
