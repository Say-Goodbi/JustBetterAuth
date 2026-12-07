import { afterEach, describe, expect, it, vi } from 'vitest'
import { resolveConfig } from '../../src/core/config'
import { ConfigError } from '../../src/core/errors'
import { request, withTimeout } from '../../src/oauth/http'
import { setupOAuth } from './oauth-helpers'
import { setup } from './helpers'
import { codeFor, enableFor, GOOD_PASSWORD, signedIn } from './two-factor-helpers'

const base = {
  baseUrl: 'https://app.example.com',
  vault: { keys: { 1: Buffer.alloc(32, 1).toString('base64') }, activeKeyVersion: 1 },
}

describe('timing options', () => {
  afterEach(() => vi.useRealTimers())

  it('keeps the old values by default', () => {
    const config = resolveConfig(base)
    expect(config.http).toEqual({ timeoutMs: 10_000 })
    expect(config.vault).toEqual({ lockTtlMs: 30_000, waitMs: 35_000 })
    expect(config.oauth).toEqual({ flowTtlSeconds: 600 })
    expect(config.twoFactor.challengeTtlSeconds).toBe(300)
    expect(config.native).toMatchObject({ codeTtlSeconds: 60, linkTicketTtlSeconds: 120 })
  })

  it('refuses values out of bounds or in the wrong order', () => {
    for (const bad of [
      { http: { timeoutMs: 500 } },
      { oauth: { flowTtlSeconds: 7200 } },
      { twoFactor: { challengeTtlSeconds: 10 } },
      { native: { codeTtlSeconds: 3600 } },
      { native: { linkTicketTtlSeconds: 5 } },
      // The lock must outlive a provider call, and a waiter must outlive the lock.
      { http: { timeoutMs: 30_000 } },
      { vault: { ...base.vault, waitMs: 30_000 } },
    ]) {
      expect(() => resolveConfig({ ...base, ...bad }), JSON.stringify(bad)).toThrow(ConfigError)
    }
    expect(() =>
      resolveConfig({ ...base, http: { timeoutMs: 20_000 }, vault: { ...base.vault, lockTtlMs: 25_000 } }),
    ).not.toThrow()
  })

  it('gives up on a provider call after the configured timeout', async () => {
    vi.useFakeTimers()
    const hang: typeof fetch = () => new Promise<Response>(() => {})
    const settled = vi.fn()
    request(withTimeout(hang, 2_000), 'https://provider.test/token').then(settled, settled)
    await vi.advanceTimersByTimeAsync(1_999)
    expect(settled).not.toHaveBeenCalled()
    await vi.advanceTimersByTimeAsync(1)
    expect(settled).toHaveBeenCalledWith(expect.objectContaining({ code: 'PROVIDER_UNAVAILABLE' }))
  })

  it('uses the configured flow lifetime for the flow and its cookie', async () => {
    const { start, callback, mock, clock } = await setupOAuth({}, { oauth: { flowTtlSeconds: 120 } })
    const finish = async (started: Awaited<ReturnType<typeof start>>) => {
      const authorized = mock.authorize(started.location!)
      const done = await callback(
        { code: authorized.code, state: authorized.state, iss: authorized.iss },
        started.flowCookie,
      )
      return done.response.headers.get('location')!
    }

    const late = await start()
    expect(late.response.headers.getSetCookie()[0]).toContain('Max-Age=120')
    clock.advance(121_000)
    expect(await finish(late)).toContain('code=OAUTH_STATE_INVALID')

    const inTime = await start()
    clock.advance(100_000)
    expect(await finish(inTime)).not.toContain('auth-error')
  })

  it('uses the configured challenge lifetime for the second step', async () => {
    const t = setup({ twoFactor: { challengeTtlSeconds: 60 } })
    const { cookie } = await signedIn(t)
    const enabled = await enableFor(t, cookie)
    await t.call('POST', '/sign-out', { cookie: enabled.cookie })
    const challenge = async () =>
      (
        await t.call('POST', '/sign-in/email', {
          body: { email: 'ada@example.com', password: GOOD_PASSWORD },
        })
      ).json.challenge as string
    const verify = async (id: string) =>
      t.call('POST', '/two-factor/verify', {
        body: { challenge: id, code: await codeFor(t, enabled.secret) },
      })

    const late = await challenge()
    t.clock.advance(61_000)
    expect((await verify(late)).json.error.details).toEqual({ reason: 'challenge' })

    const inTime = await challenge()
    t.clock.advance(50_000)
    expect((await verify(inTime)).status).toBe(200)
  })
})
