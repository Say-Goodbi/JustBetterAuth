import { describe, expect, it, vi } from 'vitest'
import { AuthError } from '../../src/core/errors'
import { request } from '../../src/oauth/http'
import { exchangeCode } from '../../src/oauth/token-exchange'
import { makeProvider } from './fixtures'

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

const input = (http: typeof fetch, provider = makeProvider()) => ({
  provider,
  code: 'code-1',
  verifier: 'verifier-1',
  redirectUri: 'http://localhost:8080/api/auth/oauth/acme/callback',
  requestedScopes: ['openid', 'email'],
  http,
})

const ok = { access_token: 'at-1', token_type: 'Bearer', expires_in: 3600 }

describe('exchangeCode', () => {
  it('posts the code with the PKCE verifier and the client secret, and normalizes the answer', async () => {
    const http = vi.fn(async (_url: string | URL | Request, _init?: RequestInit) =>
      json({ ...ok, refresh_token: 'rt-1', id_token: 'jwt', scope: 'openid email profile' }),
    )
    const tokens = await exchangeCode(input(http as never))
    expect(tokens).toEqual({
      accessToken: 'at-1',
      refreshToken: 'rt-1',
      idToken: 'jwt',
      expiresInSeconds: 3600,
      scopes: ['openid', 'email', 'profile'],
    })
    const [url, init] = http.mock.calls[0]!
    expect(url).toBe('https://idp.example/token')
    expect(init!.method).toBe('POST')
    expect(init!.redirect).toBe('error')
    const body = new URLSearchParams(init!.body as URLSearchParams)
    expect(Object.fromEntries(body)).toEqual({
      grant_type: 'authorization_code',
      code: 'code-1',
      redirect_uri: 'http://localhost:8080/api/auth/oauth/acme/callback',
      code_verifier: 'verifier-1',
      client_id: 'client-1',
      client_secret: 'secret-1',
    })
    expect(new Headers(init!.headers).get('accept')).toBe('application/json')
  })

  it('uses HTTP Basic with form-encoded credentials when the provider says so', async () => {
    const http = vi.fn(async (_u: string | URL | Request, _i?: RequestInit) => json(ok))
    const provider = makeProvider({
      client: { id: 'id with space', secret: 's:e/c+ret' },
      token: {
        url: 'https://idp.example/token',
        authMethod: 'client_secret_basic',
        sendSecret: true,
      },
    })
    await exchangeCode(input(http as never, provider))
    const init = http.mock.calls[0]![1]!
    const [id, secret] = atob(
      new Headers(init.headers).get('authorization')!.slice('Basic '.length),
    ).split(':')
    expect(decodeURIComponent(id!.replace(/\+/g, ' '))).toBe('id with space')
    expect(decodeURIComponent(secret!.replace(/\+/g, ' '))).toBe('s:e/c+ret')
    const body = new URLSearchParams(init.body as URLSearchParams)
    expect(body.has('client_secret')).toBe(false)
  })

  it('sends no secret when the provider is declared as a public client', async () => {
    const http = vi.fn(async (_u: string | URL | Request, _i?: RequestInit) => json(ok))
    const provider = makeProvider({
      token: {
        url: 'https://idp.example/token',
        authMethod: 'client_secret_post',
        sendSecret: false,
      },
    })
    await exchangeCode(input(http as never, provider))
    const init = http.mock.calls[0]![1]!
    const body = new URLSearchParams(init.body as URLSearchParams)
    expect(body.get('client_id')).toBe('client-1')
    expect(body.has('client_secret')).toBe(false)
    expect(new Headers(init.headers).has('authorization')).toBe(false)
  })

  it('adds extra parameters but never overrides the grant', async () => {
    const http = vi.fn(async (_u: string | URL | Request, _i?: RequestInit) => json(ok))
    const provider = makeProvider({
      token: {
        url: 'https://idp.example/token',
        authMethod: 'client_secret_post',
        sendSecret: true,
        extraParams: { resource: 'api', grant_type: 'password', code: 'evil' },
      },
    })
    await exchangeCode(input(http as never, provider))
    const body = new URLSearchParams(http.mock.calls[0]![1]!.body as URLSearchParams)
    expect(body.get('resource')).toBe('api')
    expect(body.get('grant_type')).toBe('authorization_code')
    expect(body.get('code')).toBe('code-1')
  })

  it('falls back to the requested scopes, and accepts comma-separated and string values', async () => {
    const plain = await exchangeCode(input((async () => json(ok)) as never))
    expect(plain.scopes).toEqual(['openid', 'email'])
    const github = await exchangeCode(
      input((async () =>
        json({ ...ok, expires_in: '28800', scope: 'read:user,user:email' })) as never),
    )
    expect(github.scopes).toEqual(['read:user', 'user:email'])
    expect(github.expiresInSeconds).toBe(28800)
  })

  it('accepts the token type in any case and refuses other types', async () => {
    await expect(
      exchangeCode(input((async () => json({ ...ok, token_type: 'bearer' })) as never)),
    ).resolves.toBeDefined()
    await expect(
      exchangeCode(input((async () => json({ ...ok, token_type: 'mac' })) as never)),
    ).rejects.toMatchObject({ code: 'OAUTH_PROVIDER_ERROR' })
  })

  it('maps provider errors to their error code only, never the description or secrets', async () => {
    const http = (async () =>
      json(
        { error: 'invalid_grant', error_description: 'code abc expired for secret-1' },
        400,
      )) as never
    const error = (await exchangeCode(input(http)).catch((e: unknown) => e)) as AuthError
    expect(error.code).toBe('OAUTH_PROVIDER_ERROR')
    expect(error.details).toEqual({ providerError: 'invalid_grant' })
    expect(JSON.stringify(error)).not.toContain('secret-1')
    expect(error.message).not.toContain('abc')
  })

  it('treats a 200 answer carrying an error field as an error (GitHub)', async () => {
    const error = (await exchangeCode(
      input((async () => json({ error: 'bad_verification_code' })) as never),
    ).catch((e: unknown) => e)) as AuthError
    expect(error.details).toEqual({ providerError: 'bad_verification_code' })
  })

  it('does not echo an error code that is not code-shaped', async () => {
    const error = (await exchangeCode(
      input((async () => json({ error: '<script>alert(1)</script>' }, 400)) as never),
    ).catch((e: unknown) => e)) as AuthError
    expect(error.details).toEqual({ providerError: 'unknown' })
  })

  it('reports 5xx, network failures and unusable answers distinctly', async () => {
    const down = await exchangeCode(input((async () => json({}, 503)) as never)).catch(
      (e: unknown) => e,
    )
    expect(down).toMatchObject({ code: 'PROVIDER_UNAVAILABLE' })
    const refused = await exchangeCode(
      input((async () => {
        throw new TypeError('fetch failed secret-1')
      }) as never),
    ).catch((e: unknown) => e)
    expect(refused).toMatchObject({ code: 'PROVIDER_UNAVAILABLE' })
    expect(JSON.stringify(refused)).not.toContain('secret-1')
    for (const body of [
      {},
      { access_token: '', token_type: 'Bearer' },
      { access_token: 1, token_type: 'Bearer' },
      'text',
    ]) {
      const bad = await exchangeCode(input((async () => json(body)) as never)).catch(
        (e: unknown) => e,
      )
      expect(bad).toMatchObject({
        code: 'OAUTH_PROVIDER_ERROR',
        details: { providerError: 'invalid_response' },
      })
    }
    const html = await exchangeCode(
      input((async () => new Response('<html>', { status: 200 })) as never),
    ).catch((e: unknown) => e)
    expect(html).toMatchObject({ code: 'OAUTH_PROVIDER_ERROR' })
  })
})

describe('request', () => {
  it('refuses redirects, an oversized declared body and an oversized streamed body', async () => {
    const seen: RequestInit[] = []
    await request(
      (async (_u: unknown, init?: RequestInit) => {
        seen.push(init!)
        return new Response('ok')
      }) as never,
      'https://x.example',
    )
    expect(seen[0]!.redirect).toBe('error')

    const declared = new Response('x', { headers: { 'content-length': '5000000' } })
    await expect(
      request((async () => declared) as never, 'https://x.example'),
    ).rejects.toMatchObject({ code: 'PROVIDER_UNAVAILABLE' })

    const chunk = new TextEncoder().encode('x'.repeat(1000))
    const stream = new ReadableStream<Uint8Array>({ pull: (c) => c.enqueue(chunk) })
    await expect(
      request(
        (async () => new Response(stream)) as never,
        'https://x.example',
        {},
        { maxBytes: 5000 },
      ),
    ).rejects.toMatchObject({ code: 'PROVIDER_UNAVAILABLE' })
  })
})
