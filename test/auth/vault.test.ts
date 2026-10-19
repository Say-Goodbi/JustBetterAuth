import { describe, expect, it } from 'vitest'
import { createAuth } from '../../src/auth/create-auth'
import { buildDeps } from '../../src/auth/deps'
import { createVault, UpstreamUnauthorized } from '../../src/auth/vault'
import { AuthError } from '../../src/core/errors'
import { StorageError } from '../../src/storage/types'
import { createSealer } from '../../src/vault/seal'
import { setupOAuth } from './oauth-helpers'

type OAuthTester = Awaited<ReturnType<typeof setupOAuth>>

/** A password user with one linked mock account. */
async function connected(
  options: Parameters<typeof setupOAuth>[0] = {},
  overrides: Parameters<typeof setupOAuth>[1] = {},
) {
  const t = await setupOAuth(options, overrides)
  const { user, cookie } = await t.passwordUser()
  const linked = await t.link(cookie, 'g-1')
  const [account] = await t.storage.accounts.listByUser(user.id)
  const refreshCalls = () => t.mock.calls.filter((c) => c.kind === 'refresh').length
  const expire = () => t.clock.advance(3600 * 1000)
  return { t, user, cookie: linked.sessionCookie, account: account!, refreshCalls, expire }
}

const codeOf = async (promise: Promise<unknown>) =>
  ((await promise.catch((e: unknown) => e)) as AuthError).code
const openAccess = (
  t: OAuthTester,
  account: { id: string; accessTokenEnc: Uint8Array; encKeyVersion: number },
) =>
  createSealer(t.options.vault).open({
    rowId: account.id,
    column: 'access',
    ciphertext: account.accessTokenEnc,
    keyVersion: account.encKeyVersion,
  })

describe('vault.getAccessToken', () => {
  it('returns the stored token without calling the provider while it is valid', async () => {
    const { t, user, account, refreshCalls } = await connected()
    const result = await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' })
    expect(result.token).toBe(await openAccess(t, account))
    expect(result).toMatchObject({ accountId: account.id, scopes: ['openid', 'email', 'profile'] })
    expect(result.expiresAt).toEqual(account.expiresAt)
    expect(refreshCalls()).toBe(0)
  })

  it('refreshes an expired token once, stores the new one encrypted, and returns it', async () => {
    const { t, user, account, refreshCalls, expire } = await connected()
    expire()
    const result = await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' })
    expect(refreshCalls()).toBe(1)
    expect(result.token).not.toBe(await openAccess(t, account))
    const stored = (await t.storage.accounts.byId(account.id))!
    expect(await openAccess(t, stored)).toBe(result.token)
    expect(stored.lastRefreshedAt).toEqual(t.clock.now())
    expect(stored.expiresAt).toEqual(new Date(t.clock.now().getTime() + 3600 * 1000))
    expect(JSON.stringify(stored)).not.toContain(result.token)
    // and the next call is served from the row
    await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' })
    expect(refreshCalls()).toBe(1)
  })

  it('refreshes a token that is about to expire (within 60 seconds), and on request', async () => {
    const { t, user, refreshCalls } = await connected()
    t.clock.advance(3600 * 1000 - 30_000)
    await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' })
    expect(refreshCalls()).toBe(1)
    await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock', forceRefresh: true })
    expect(refreshCalls()).toBe(2)
  })

  it('makes one provider call for ten concurrent requests with an expired token (S11)', async () => {
    const { t, user, refreshCalls, expire } = await connected()
    t.mock.knobs.delayRefreshMs = 60
    expire()
    const results = await Promise.all(
      Array.from({ length: 10 }, () =>
        t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }),
      ),
    )
    expect(refreshCalls()).toBe(1)
    expect(new Set(results.map((r) => r.token)).size).toBe(1)
  })

  it('makes one provider call when two server instances ask at once (the lock, not just the process)', async () => {
    const { t, user, refreshCalls, expire } = await connected()
    const second = createAuth(t.options)
    t.mock.knobs.delayRefreshMs = 120
    expire()
    const results = await Promise.all([
      t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }),
      second.vault.getAccessToken({ userId: user.id, provider: 'mock' }),
    ])
    expect(refreshCalls()).toBe(1)
    expect(results[0]!.token).toBe(results[1]!.token)
  })

  it('does not refresh again when another process refreshed between our read and our turn at the lock', async () => {
    const { t, user, refreshCalls, expire } = await connected()
    const other = createAuth(t.options)
    expire()
    // We read the expired account; before we take the lock, the other instance refreshes it.
    const read = t.storage.accounts.listByUser.bind(t.storage.accounts)
    let interfered = false
    t.storage.accounts.listByUser = async (userId) => {
      const stale = await read(userId)
      if (!interfered) {
        interfered = true
        await other.vault.getAccessToken({ userId, provider: 'mock' })
      }
      return stale
    }
    const result = await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' })
    expect(refreshCalls()).toBe(1)
    expect(result.token).toMatch(/^mock-at-/)
  })

  it('recovers when the lock holder died: the lock expires and the next caller refreshes (S12)', async () => {
    const { t, user, account, refreshCalls, expire } = await connected()
    expire()
    await t.kv.set(`lock:refresh:${account.id}`, 'a-dead-process', 15_000)
    const pending = t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' })
    await new Promise((resolve) => setTimeout(resolve, 120))
    t.clock.advance(16_000) // the lock's lifetime passes
    const result = await pending
    expect(result.token).toMatch(/^mock-at-/)
    expect(refreshCalls()).toBe(1)
  })

  it('gives up with REFRESH_TIMEOUT when the lock never frees up', async () => {
    const { t, user, account, expire } = await connected()
    expire()
    await t.kv.set(`lock:refresh:${account.id}`, 'stuck', 600_000)
    const vault = createVault(buildDeps(t.options), { waitMs: 150, pollMs: 20 })
    expect(await codeOf(vault.getAccessToken({ userId: user.id, provider: 'mock' }))).toBe(
      'REFRESH_TIMEOUT',
    )
  })

  it('releases the lock after a refresh, also a failed one', async () => {
    const { t, user, account, expire } = await connected()
    expire()
    t.mock.failNextRefreshWith(503)
    await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }).catch(() => undefined)
    expect(await t.kv.get(`lock:refresh:${account.id}`)).toBeNull()
  })

  it('persists a rotated refresh token and uses it next time; keeps the old one when none is issued', async () => {
    const rotating = await connected({ rotation: 'always' })
    const before = (await rotating.t.storage.accounts.byId(rotating.account.id))!
    rotating.expire()
    await rotating.t.auth.vault.getAccessToken({ userId: rotating.user.id, provider: 'mock' })
    const after = (await rotating.t.storage.accounts.byId(rotating.account.id))!
    expect(after.refreshTokenEnc).not.toEqual(before.refreshTokenEnc)
    rotating.expire()
    await expect(
      rotating.t.auth.vault.getAccessToken({ userId: rotating.user.id, provider: 'mock' }),
    ).resolves.toBeDefined()

    const plain = await connected()
    const kept = (await plain.t.storage.accounts.byId(plain.account.id))!
    plain.expire()
    await plain.t.auth.vault.getAccessToken({ userId: plain.user.id, provider: 'mock' })
    const sealer = createSealer(plain.t.options.vault)
    const open = async (a: typeof kept) =>
      sealer.open({
        rowId: a.id,
        column: 'refresh',
        ciphertext: a.refreshTokenEnc!,
        keyVersion: a.encKeyVersion,
      })
    expect(await open((await plain.t.storage.accounts.byId(plain.account.id))!)).toBe(
      await open(kept),
    )
  })

  it('marks the account needs_reauth when the provider rejects the refresh token, fires the hook, and stops calling the provider (S14)', async () => {
    const events: unknown[] = []
    const { t, user, account, refreshCalls, expire } = await connected(
      {},
      { hooks: { 'account.needsReauth': (e) => void events.push(e) } },
    )
    expire()
    t.mock.failNextRefreshWith('invalid_grant')
    expect(await codeOf(t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }))).toBe(
      'NEEDS_REAUTH',
    )
    expect((await t.storage.accounts.byId(account.id))!.status).toBe('needs_reauth')
    expect(events).toEqual([{ userId: user.id, accountId: account.id, provider: 'mock' }])
    expect(await codeOf(t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }))).toBe(
      'NEEDS_REAUTH',
    )
    expect(
      await codeOf(
        t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock', accountId: account.id }),
      ),
    ).toBe('NEEDS_REAUTH')
    expect(refreshCalls()).toBe(1)
  })

  it('a provider outage is PROVIDER_UNAVAILABLE and does not change the account (S14)', async () => {
    const { t, user, account, expire } = await connected()
    expire()
    t.mock.failNextRefreshWith(503)
    expect(await codeOf(t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }))).toBe(
      'PROVIDER_UNAVAILABLE',
    )
    expect((await t.storage.accounts.byId(account.id))!.status).toBe('active')
    expect(
      (await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' })).token,
    ).toMatch(/^mock-at-/)
  })

  it('a refresh that the provider accepted but we could not store ends in needs_reauth on the next try (S13)', async () => {
    const { t, user, account, expire } = await connected({ rotation: 'always' })
    expire()
    const update = t.storage.accounts.update
    t.storage.accounts.update = async () => {
      throw new StorageError('unavailable', 'blip')
    }
    await expect(
      t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }),
    ).rejects.toBeInstanceOf(StorageError)
    t.storage.accounts.update = update
    // the provider already retired the old refresh token
    expect(await codeOf(t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }))).toBe(
      'NEEDS_REAUTH',
    )
    expect((await t.storage.accounts.byId(account.id))!.status).toBe('needs_reauth')
  })

  it('an expired token with no refresh token means the connection is over', async () => {
    const { t, user, account, expire } = await connected()
    await t.storage.accounts.update(account.id, { refreshTokenEnc: null })
    expire()
    expect(await codeOf(t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }))).toBe(
      'NEEDS_REAUTH',
    )
    expect((await t.storage.accounts.byId(account.id))!.status).toBe('needs_reauth')
  })

  it('a token that never expires is returned as it is (GitHub OAuth Apps)', async () => {
    const { t, user, account, refreshCalls, expire } = await connected()
    await t.storage.accounts.update(account.id, { expiresAt: null, refreshTokenEnc: null })
    expire()
    expect(
      (await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' })).expiresAt,
    ).toBeNull()
    expect(refreshCalls()).toBe(0)
  })

  it('refuses a refresh for a provider this server no longer has configured', async () => {
    const { t, user, expire } = await connected()
    const bare = createAuth({ ...t.options, providers: [] })
    expire()
    expect(await codeOf(bare.vault.getAccessToken({ userId: user.id, provider: 'mock' }))).toBe(
      'PROVIDER_UNAVAILABLE',
    )
  })
})

describe('vault account selection (S15)', () => {
  it('has no account, an ambiguous choice and a clear one', async () => {
    const t = await setupOAuth()
    const { user, cookie } = await t.passwordUser()
    expect(await codeOf(t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }))).toBe(
      'ACCOUNT_NOT_FOUND',
    )

    const first = await t.link(cookie, 'g-1')
    await expect(
      t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }),
    ).resolves.toBeDefined()

    await t.link(first.sessionCookie, 'g-2')
    const error = (await t.auth.vault
      .getAccessToken({ userId: user.id, provider: 'mock' })
      .catch((e: unknown) => e)) as AuthError
    expect(error.code).toBe('ACCOUNT_AMBIGUOUS')
    const candidates = error.details!.candidates as Array<{
      id: string
      label: string
      email: string
    }>
    expect(candidates.map((c) => c.label).sort()).toEqual([
      'g-1@provider.example',
      'g-2@provider.example',
    ])
    expect(JSON.stringify(error.details)).not.toMatch(/mock-at-|Enc/)

    const accounts = await t.storage.accounts.listByUser(user.id)
    for (const account of accounts) {
      const token = await t.auth.vault.getAccessToken({
        userId: user.id,
        provider: 'mock',
        accountId: account.id,
      })
      expect(token.accountId).toBe(account.id)
    }
  })

  it("another user's account id is not found, indistinguishable from one that does not exist", async () => {
    const t = await setupOAuth()
    const ada = await t.passwordUser()
    const grace = await t.passwordUser('grace@example.com')
    await t.link(ada.cookie, 'g-1')
    const [theirs] = await t.storage.accounts.listByUser(ada.user.id)
    expect(
      await codeOf(
        t.auth.vault.getAccessToken({
          userId: grace.user.id,
          provider: 'mock',
          accountId: theirs!.id,
        }),
      ),
    ).toBe('ACCOUNT_NOT_FOUND')
    expect(
      await codeOf(
        t.auth.vault.getAccessToken({ userId: grace.user.id, provider: 'mock', accountId: 'nope' }),
      ),
    ).toBe('ACCOUNT_NOT_FOUND')
    expect(
      await codeOf(t.auth.vault.getAccessToken({ userId: grace.user.id, provider: 'mock' })),
    ).toBe('ACCOUNT_NOT_FOUND')
  })

  it('skips an account that needs reconnecting when another one is active', async () => {
    const t = await setupOAuth()
    const { user, cookie } = await t.passwordUser()
    const first = await t.link(cookie, 'g-1')
    await t.link(first.sessionCookie, 'g-2')
    const [a, b] = await t.storage.accounts.listByUser(user.id)
    await t.storage.accounts.update(a!.id, { status: 'needs_reauth' })
    expect(
      (await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' })).accountId,
    ).toBe(b!.id)
    await t.storage.accounts.update(b!.id, { status: 'needs_reauth' })
    expect(await codeOf(t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }))).toBe(
      'NEEDS_REAUTH',
    )
  })

  it('ignores accounts of other providers', async () => {
    const { t, user } = await connected()
    expect(await codeOf(t.auth.vault.getAccessToken({ userId: user.id, provider: 'google' }))).toBe(
      'ACCOUNT_NOT_FOUND',
    )
  })
})

describe('vault scopes', () => {
  it('SCOPE_MISSING lists what is missing, before any refresh is attempted', async () => {
    const { t, user, refreshCalls, expire } = await connected()
    expire()
    const error = (await t.auth.vault
      .getAccessToken({
        userId: user.id,
        provider: 'mock',
        requiredScopes: ['openid', 'gmail.readonly'],
      })
      .catch((e: unknown) => e)) as AuthError
    expect(error.code).toBe('SCOPE_MISSING')
    expect(error.details).toEqual({ missing: ['gmail.readonly'] })
    expect(refreshCalls()).toBe(0)
    await expect(
      t.auth.vault.getAccessToken({
        userId: user.id,
        provider: 'mock',
        requiredScopes: ['openid', 'email'],
      }),
    ).resolves.toBeDefined()
  })

  it('a scope added by incremental consent is then available', async () => {
    const { t, user, cookie } = await connected()
    await t.link(cookie, 'g-1', '&scopes=gmail.readonly')
    await expect(
      t.auth.vault.getAccessToken({
        userId: user.id,
        provider: 'mock',
        requiredScopes: ['gmail.readonly'],
      }),
    ).resolves.toBeDefined()
  })
})

describe('vault.withAccessToken', () => {
  it('passes the token to the callback and returns its result', async () => {
    const { t, user } = await connected()
    expect(
      await t.auth.vault.withAccessToken({ userId: user.id, provider: 'mock' }, async (token) =>
        token.slice(0, 7),
      ),
    ).toBe('mock-at')
  })

  it('refreshes once and retries when the upstream rejects the token', async () => {
    const { t, user, refreshCalls } = await connected()
    const seen: string[] = []
    const result = await t.auth.vault.withAccessToken(
      { userId: user.id, provider: 'mock' },
      async (token) => {
        seen.push(token)
        if (seen.length === 1) throw new UpstreamUnauthorized()
        return 'ok'
      },
    )
    expect(result).toBe('ok')
    expect(seen).toHaveLength(2)
    expect(seen[1]).not.toBe(seen[0])
    expect(refreshCalls()).toBe(1)
  })

  it('does not retry twice, and does not swallow other errors', async () => {
    const { t, user, refreshCalls } = await connected()
    await expect(
      t.auth.vault.withAccessToken({ userId: user.id, provider: 'mock' }, async () => {
        throw new UpstreamUnauthorized()
      }),
    ).rejects.toBeInstanceOf(UpstreamUnauthorized)
    expect(refreshCalls()).toBe(1)
    await expect(
      t.auth.vault.withAccessToken({ userId: user.id, provider: 'mock' }, async () => {
        throw new Error('boom')
      }),
    ).rejects.toThrow('boom')
  })
})

describe('vault.seal and open', () => {
  it('lets an app encrypt its own secrets with the same keys and AAD rule', async () => {
    const { t } = await connected()
    const sealed = await t.auth.vault.seal({
      rowId: 'row-1',
      column: 'api_key',
      plaintext: 'sk-secret',
    })
    expect(await t.auth.vault.open({ rowId: 'row-1', column: 'api_key', ...sealed })).toBe(
      'sk-secret',
    )
    await expect(
      t.auth.vault.open({ rowId: 'row-2', column: 'api_key', ...sealed }),
    ).rejects.toMatchObject({ code: 'DECRYPT_FAILED' })
  })
})

describe('vault and logs', () => {
  it('no token ever reaches a log line, whatever happens', async () => {
    const { t, user, expire } = await connected()
    expire()
    t.mock.failNextRefreshWith('invalid_grant')
    await t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }).catch(() => undefined)
    expect(JSON.stringify(t.logs)).not.toMatch(/mock-at-|mock-rt-/)
  })
})
