import { describe, expect, it, vi } from 'vitest'
import { AuthError } from '../../src/core/errors'
import { refreshAccessToken } from '../../src/oauth/refresh'
import { runFlow } from './flow'
import { makeProvider } from './fixtures'

async function connected(options: Parameters<typeof runFlow>[0] = {}) {
  const flow = await runFlow(options)
  const tokens = await flow.tokens()
  const refresh = (refreshToken = tokens.refreshToken!, provider = flow.provider) =>
    refreshAccessToken({ provider, refreshToken, scopes: tokens.scopes, http: flow.mock.fetch })
  return { flow, tokens, refresh }
}

const codeOf = async (promise: Promise<unknown>) =>
  ((await promise.catch((e: unknown) => e)) as AuthError).code

describe('refreshAccessToken', () => {
  it('returns a new access token and keeps the old refresh token when the provider issues none', async () => {
    const { tokens, refresh } = await connected()
    const fresh = await refresh()
    expect(fresh.accessToken).not.toBe(tokens.accessToken)
    expect(fresh.refreshToken).toBeUndefined()
    expect(fresh.expiresInSeconds).toBe(3600)
    expect(fresh.scopes).toEqual(tokens.scopes)
  })

  it('returns the new refresh token when the provider rotates it, and the old one stops working', async () => {
    const { tokens, refresh } = await connected({ rotation: 'always' })
    const fresh = await refresh()
    expect(fresh.refreshToken).toMatch(/^mock-rt-/)
    expect(fresh.refreshToken).not.toBe(tokens.refreshToken)
    expect(await codeOf(refresh(tokens.refreshToken!))).toBe('NEEDS_REAUTH')
  })

  it('reports a refresh token the provider rejects as NEEDS_REAUTH, for both error codes', async () => {
    const { flow, refresh } = await connected()
    expect(await codeOf(refresh('mock-rt-unknown'))).toBe('NEEDS_REAUTH')
    flow.mock.failNextRefreshWith('invalid_grant')
    expect(await codeOf(refresh())).toBe('NEEDS_REAUTH')

    const http = vi.fn(
      async () => new Response(JSON.stringify({ error: 'invalid_token' }), { status: 401 }),
    )
    const error = await refreshAccessToken({
      provider: flow.provider,
      refreshToken: 'x',
      scopes: [],
      http: http as never,
    }).catch((e: unknown) => e)
    expect((error as AuthError).code).toBe('NEEDS_REAUTH')
  })

  it('does not blame the account for a provider outage or our own misconfiguration', async () => {
    const { flow, refresh } = await connected()
    flow.mock.failNextRefreshWith(503)
    expect(await codeOf(refresh())).toBe('PROVIDER_UNAVAILABLE')
    const wrong = { ...flow.provider, client: { ...flow.provider.client, secret: 'nope' } }
    const error = (await refresh(undefined, wrong).catch((e: unknown) => e)) as AuthError
    expect(error.code).toBe('OAUTH_PROVIDER_ERROR')
    expect(error.details).toEqual({ providerError: 'invalid_client' })
  })

  it('sends the granted scopes only when the provider requires them', async () => {
    const seen: URLSearchParams[] = []
    const http = (async (_url: unknown, init?: RequestInit) => {
      seen.push(new URLSearchParams(init!.body as URLSearchParams))
      return new Response(JSON.stringify({ access_token: 'at', token_type: 'Bearer' }))
    }) as never
    const needs = makeProvider({
      refresh: { supported: true, rotation: 'always', sendScope: true, offlineRequest: null },
    })
    const result = await refreshAccessToken({
      provider: needs,
      refreshToken: 'rt',
      scopes: ['a', 'b'],
      http,
    })
    expect(seen[0]!.get('scope')).toBe('a b')
    expect(seen[0]!.get('grant_type')).toBe('refresh_token')
    expect(seen[0]!.get('client_secret')).toBe('secret-1')
    expect(result.scopes).toEqual(['a', 'b']) // none reported: the granted set stays
    await refreshAccessToken({ provider: makeProvider(), refreshToken: 'rt', scopes: ['a'], http })
    expect(seen[1]!.has('scope')).toBe(false)
  })

  it('treats a provider without refresh support as needing a new connection', async () => {
    const provider = makeProvider({
      refresh: { supported: false, rotation: 'never', sendScope: false, offlineRequest: null },
    })
    const http = vi.fn()
    expect(
      await codeOf(
        refreshAccessToken({ provider, refreshToken: 'rt', scopes: [], http: http as never }),
      ),
    ).toBe('NEEDS_REAUTH')
    expect(http).not.toHaveBeenCalled()
  })

  it('reports an unusable answer as a provider error', async () => {
    const http = (async () => new Response(JSON.stringify({ nope: true }))) as never
    expect(
      await codeOf(
        refreshAccessToken({ provider: makeProvider(), refreshToken: 'rt', scopes: [], http }),
      ),
    ).toBe('OAUTH_PROVIDER_ERROR')
  })
})
