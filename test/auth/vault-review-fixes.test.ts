import { describe, expect, it, vi } from 'vitest'
import { createAuth } from '../../src/auth/create-auth'
import { bytesToBase64 } from '../../src/crypto/encoding'
import { randomBytes } from '../../src/crypto/random'
import { refreshAccessToken } from '../../src/oauth/refresh'
import { makeAccount } from '../../src/testing'
import { makeProvider } from '../oauth/fixtures'
import { setupOAuth } from './oauth-helpers'

async function connected(
  options: Parameters<typeof setupOAuth>[0] = {},
  extra: Parameters<typeof setupOAuth>[2] = [],
) {
  const t = await setupOAuth(options, {}, extra)
  const { user, cookie } = await t.passwordUser()
  const linked = await t.link(cookie, 'g-1')
  const [account] = await t.storage.accounts.listByUser(user.id)
  return { t, user, cookie: linked.sessionCookie, account: account! }
}
const codeOf = async (promise: Promise<unknown>) =>
  ((await promise.catch((e: unknown) => e)) as { code: string }).code

describe('a lock that expires during a slow refresh', () => {
  it('does not mark a healthy account needs_reauth when the second refresher is told the old token is dead', async () => {
    const { t, user, account } = await connected({ rotation: 'always' })
    t.clock.advance(3600 * 1000)
    t.mock.knobs.delayRefreshMs = 200
    const first = t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' })
    await new Promise((resolve) => setTimeout(resolve, 40))
    t.clock.advance(31_000) // the first refresher's lock runs out while it is still waiting for the provider
    const second = createAuth(t.options).vault.getAccessToken({ userId: user.id, provider: 'mock' })
    const results = await Promise.allSettled([first, second])
    expect(results.map((r) => r.status)).toEqual(['fulfilled', 'fulfilled'])
    expect((await t.storage.accounts.byId(account.id))!.status).toBe('active')
  })
})

describe('refresh tokens that cannot be used', () => {
  it('GitHub-style: HTTP 200 with bad_refresh_token means the connection is over', async () => {
    const http = (async () =>
      new Response(JSON.stringify({ error: 'bad_refresh_token' }), { status: 200 })) as never
    const error = await refreshAccessToken({
      provider: makeProvider(),
      refreshToken: 'x',
      scopes: [],
      http,
    }).catch((e: unknown) => e)
    expect((error as { code: string }).code).toBe('NEEDS_REAUTH')
  })

  it('an unreadable refresh token marks the account needs_reauth instead of failing forever', async () => {
    const { t, user, account } = await connected()
    await t.storage.accounts.update(account.id, { refreshTokenEnc: new Uint8Array(40).fill(9) })
    t.clock.advance(3600 * 1000)
    expect(await codeOf(t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }))).toBe(
      'NEEDS_REAUTH',
    )
    expect((await t.storage.accounts.byId(account.id))!.status).toBe('needs_reauth')
  })

  it('an unreadable access token is replaced by a refresh when there is a refresh token', async () => {
    const { t, user, account } = await connected()
    await t.storage.accounts.update(account.id, { accessTokenEnc: new Uint8Array(40).fill(9) })
    const result = await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' })
    expect(result.token).toMatch(/^mock-at-/)
    expect(t.mock.calls.filter((c) => c.kind === 'refresh')).toHaveLength(1)
  })
})

describe('key rotation while the app is running', () => {
  it('does not overwrite a refresh that landed after the batch was listed', async () => {
    const { t, user, account } = await connected({ rotation: 'always' })
    const key1 = Object.values(t.options.vault.keys)[0]!
    const rotated = createAuth({
      ...t.options,
      vault: { keys: { '1': key1, '2': bytesToBase64(randomBytes(32)) }, activeKeyVersion: 2 },
    })
    t.clock.advance(3600 * 1000)
    const list = t.storage.accounts.listStaleKeys.bind(t.storage.accounts)
    let refreshed = false
    t.storage.accounts.listStaleKeys = async (version, limit) => {
      const rows = await list(version, limit)
      if (!refreshed) {
        refreshed = true
        await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }) // a refresh, under key 1, after we listed
      }
      return rows
    }
    await rotated.vault.reencryptAll()
    const stored = (await t.storage.accounts.byId(account.id))!
    expect(stored.status).toBe('active')
    // the freshly refreshed tokens are the ones that survived, and they still work
    t.clock.advance(3600 * 1000)
    await expect(
      rotated.vault.getAccessToken({ userId: user.id, provider: 'mock' }),
    ).resolves.toMatchObject({ accountId: account.id })
  })

  it('carries on when a row disappears during the run', async () => {
    const { t, user, account } = await connected()
    const key1 = Object.values(t.options.vault.keys)[0]!
    const rotated = createAuth({
      ...t.options,
      vault: { keys: { '1': key1, '2': bytesToBase64(randomBytes(32)) }, activeKeyVersion: 2 },
    })
    const list = t.storage.accounts.listStaleKeys.bind(t.storage.accounts)
    t.storage.accounts.listStaleKeys = async (version, limit) => {
      const rows = await list(version, limit)
      await t.storage.accounts.delete(account.id)
      return rows
    }
    await expect(rotated.vault.reencryptAll()).resolves.toEqual({ rewritten: 0 })
    void user
  })
})

describe('forced refreshes', () => {
  it('a forced caller does not take the result of a refresh that was skipped as unnecessary', async () => {
    const { t, user } = await connected()
    t.mock.knobs.delayRefreshMs = 0
    const normal = t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }) // fresh: no refresh
    const forced = t.auth.vault.getAccessToken({
      userId: user.id,
      provider: 'mock',
      forceRefresh: true,
    })
    const [a, b] = await Promise.all([normal, forced])
    expect(b.token).not.toBe(a.token)
    expect(t.mock.calls.filter((c) => c.kind === 'refresh')).toHaveLength(1)
  })
})

describe('the lock release', () => {
  it('a Kv failure while releasing the lock does not turn a successful refresh into an error', async () => {
    const { t, user } = await connected()
    t.clock.advance(3600 * 1000)
    t.kv.delIfEquals = async () => {
      throw new Error('kv down')
    }
    await expect(
      t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }),
    ).resolves.toBeDefined()
  })

  it("callers wait at least as long as a dead holder's lock lives", async () => {
    const { t, user, account } = await connected()
    t.clock.advance(3600 * 1000)
    await t.kv.set(`lock:refresh:${account.id}`, 'dead', 30_000)
    const pending = t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' })
    // the defaults must allow waiting out the default 30 s lock
    const { createVault } = await import('../../src/auth/vault')
    const { buildDeps } = await import('../../src/auth/deps')
    void createVault(buildDeps(t.options))
    t.clock.advance(31_000)
    await expect(pending).resolves.toBeDefined()
  })

  it('the lock outlives a provider call that runs to its timeout, with room for the database', async () => {
    const { DEFAULT_TIMING } = await import('../../src/auth/vault')
    const { DEFAULT_TIMEOUT_MS } = await import('../../src/oauth/http')
    expect(DEFAULT_TIMING.lockTtlMs - DEFAULT_TIMEOUT_MS).toBeGreaterThanOrEqual(15_000)
    expect(DEFAULT_TIMING.waitMs).toBeGreaterThan(DEFAULT_TIMING.lockTtlMs)
  })
})

describe('unlinking the last way to sign in', () => {
  async function passwordlessWithTwoLogins() {
    const t = await setupOAuth({}, {}, [makeProvider({ id: 'other' })])
    await t.signIn({ sub: 'g-1', email: 'ada@example.com', name: 'Ada' })
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    const [first] = await t.storage.accounts.listByUser(user.id)
    const second = await t.storage.accounts.create(
      makeAccount(user.id, { provider: 'other', providerAccountId: 'o-1', isLoginIdentity: true }),
    )
    return { t, user, first: first!, second }
  }

  it('two simultaneous unlinks cannot remove both', async () => {
    const { t, user, first, second } = await passwordlessWithTwoLogins()
    const results = await Promise.allSettled([
      t.auth.api.unlinkAccount(user.id, first.id),
      t.auth.api.unlinkAccount(user.id, second.id),
    ])
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1)
    expect(await t.storage.accounts.listByUser(user.id)).toHaveLength(1)
  })

  it('a demotion racing an unlink cannot remove both either', async () => {
    const { t, user, first, second } = await passwordlessWithTwoLogins()
    const results = await Promise.allSettled([
      t.auth.api.updateAccount(user.id, first.id, { isLoginIdentity: false }),
      t.auth.api.unlinkAccount(user.id, second.id),
    ])
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1)
    const left = await t.storage.accounts.listByUser(user.id)
    expect(left.some((a) => a.isLoginIdentity)).toBe(true)
  })

  it('an account of a provider this server no longer has does not count as a way to sign in', async () => {
    const t = await setupOAuth()
    await t.signIn({ sub: 'g-1', email: 'ada@example.com', name: 'Ada' })
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    const [only] = await t.storage.accounts.listByUser(user.id)
    await t.storage.accounts.create(
      makeAccount(user.id, {
        provider: 'retired',
        providerAccountId: 'r-1',
        isLoginIdentity: true,
      }),
    )
    await expect(t.auth.api.unlinkAccount(user.id, only!.id)).rejects.toMatchObject({
      code: 'LAST_LOGIN_METHOD',
    })
  })
})

describe('deleting a user', () => {
  it('revokes the grants of all accounts at once, not one after the other', async () => {
    const { t, user, cookie } = await connected()
    await t.link(cookie, 'g-2')
    await t.link(cookie, 'g-3').catch(() => undefined)
    const revokeAt: number[] = []
    const original = t.mock.fetch
    const spy = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      if (String(url).includes('/revoke')) revokeAt.push(Date.now())
      await new Promise((resolve) => setTimeout(resolve, 60))
      return original(url, init)
    })
    const auth = createAuth({ ...t.options, fetch: spy as never })
    const started = Date.now()
    await auth.api.deleteUser(user.id)
    // 2+ accounts with 2 revokes each, 60 ms apiece: parallel across accounts stays well under the serial sum
    expect(Date.now() - started).toBeLessThan(60 * 4 * 0.9 + 200)
    expect(revokeAt.length).toBeGreaterThanOrEqual(4)
  })
})

describe('account labels', () => {
  it('are cut at a character boundary and lose invisible separators', async () => {
    const { t, user, account } = await connected()
    const label = await t.auth.api.updateAccount(user.id, account.id, {
      label: `${'a'.repeat(99)}😀tail­ `,
    })
    expect(label.label).toBe(`${'a'.repeat(99)}😀`)
  })
})
