import { describe, expect, it } from 'vitest'
import type { AuthHooks } from '../../src/auth/types'
import { setupOAuth } from './oauth-helpers'

type Tester = Awaited<ReturnType<typeof setupOAuth>>

async function withTwoAccounts(options: Parameters<typeof setupOAuth>[1] = {}) {
  const t = await setupOAuth({}, options)
  const { user, cookie } = await t.passwordUser()
  const first = await t.link(cookie, 'g-1')
  const second = await t.link(first.sessionCookie, 'g-2')
  const accounts = await t.storage.accounts.listByUser(user.id)
  return { t, user, cookie: second.sessionCookie, accounts }
}

/** A user who only has a sign-in account: no password. */
async function oauthOnly(t: Tester) {
  const signedIn = await t.signIn({ sub: 'g-1', email: 'ada@example.com', name: 'Ada' })
  const user = (await t.storage.users.byEmail('ada@example.com'))!
  const [account] = await t.storage.accounts.listByUser(user.id)
  return { user, account: account!, cookie: signedIn.sessionCookie! }
}

describe('GET /accounts', () => {
  it("lists the signed-in user's accounts without any token material", async () => {
    const { t, accounts, cookie } = await withTwoAccounts()
    const r = await t.call('GET', '/accounts', { cookie })
    expect(r.status).toBe(200)
    expect(r.json.accounts.map((a: { id: string }) => a.id).sort()).toEqual(
      accounts.map((a) => a.id).sort(),
    )
    expect(r.json.accounts[0]).toMatchObject({
      provider: 'mock',
      isLoginIdentity: false,
      status: 'active',
      scopes: expect.any(Array),
    })
    expect(r.text).not.toMatch(/mock-at-|mock-rt-|Enc|encKey/)
  })

  it("does not list other users' accounts, and needs a session", async () => {
    const { t } = await withTwoAccounts()
    const grace = await t.passwordUser('grace@example.com')
    expect((await t.call('GET', '/accounts', { cookie: grace.cookie })).json.accounts).toEqual([])
    expect((await t.call('GET', '/accounts')).status).toBe(401)
  })
})

describe('PATCH /accounts/:id', () => {
  it('renames an account, cleaning the text', async () => {
    const { t, accounts, cookie } = await withTwoAccounts()
    const r = await t.call('PATCH', `/accounts/${accounts[0]!.id}`, {
      body: { label: ' Work\u0000 Google‮ ' },
      cookie,
    })
    expect(r.json.account.label).toBe('Work Google')
    expect((await t.storage.accounts.byId(accounts[0]!.id))!.label).toBe('Work Google')
  })

  it('refuses an empty label, an empty patch and unknown shapes', async () => {
    const { t, accounts, cookie } = await withTwoAccounts()
    for (const body of [{ label: '   ' }, {}, { label: 5 }, { isLoginIdentity: 'yes' }]) {
      const r = await t.call('PATCH', `/accounts/${accounts[0]!.id}`, { body, cookie })
      expect(r.json.error.code, JSON.stringify(body)).toBe('VALIDATION_ERROR')
    }
  })

  it("answers 404 for another user's account and for one that does not exist, alike", async () => {
    const { t, accounts } = await withTwoAccounts()
    const grace = await t.passwordUser('grace@example.com')
    for (const id of [accounts[0]!.id, 'nope', '00000000-0000-4000-8000-000000000000']) {
      const r = await t.call('PATCH', `/accounts/${id}`, {
        body: { label: 'x' },
        cookie: grace.cookie,
      })
      expect(r.status, id).toBe(404)
      expect(r.json.error.code).toBe('ACCOUNT_NOT_FOUND')
    }
    expect((await t.storage.accounts.byId(accounts[0]!.id))!.label).not.toBe('x')
  })

  it('makes a data account the sign-in account, and signing in with it then works', async () => {
    const { t, user, accounts, cookie } = await withTwoAccounts()
    const r = await t.call('PATCH', `/accounts/${accounts[0]!.id}`, {
      body: { isLoginIdentity: true },
      cookie,
    })
    expect(r.json.account.isLoginIdentity).toBe(true)
    const again = await t.signIn({ sub: 'g-1', email: 'g-1@provider.example' })
    const me = await t.call('GET', '/session', { cookie: again.sessionCookie! })
    expect(me.json.user.id).toBe(user.id)
  })

  it('allows only one sign-in account per provider', async () => {
    const { t, accounts, cookie } = await withTwoAccounts()
    await t.call('PATCH', `/accounts/${accounts[0]!.id}`, {
      body: { isLoginIdentity: true },
      cookie,
    })
    const r = await t.call('PATCH', `/accounts/${accounts[1]!.id}`, {
      body: { isLoginIdentity: true },
      cookie,
    })
    expect(r.status).toBe(400)
    expect(r.json.error.details).toEqual({ reason: 'login_identity_exists' })
  })

  it('changing the sign-in account needs a recent login, renaming does not', async () => {
    const { t, accounts, cookie } = await withTwoAccounts()
    t.clock.advance(11 * 60 * 1000)
    const promote = await t.call('PATCH', `/accounts/${accounts[0]!.id}`, {
      body: { isLoginIdentity: true },
      cookie,
    })
    expect(promote.json.error.code).toBe('REAUTH_REQUIRED')
    expect(
      (await t.call('PATCH', `/accounts/${accounts[0]!.id}`, { body: { label: 'ok' }, cookie }))
        .status,
    ).toBe(200)
  })

  it('refuses to demote the last way to sign in (S20), and allows it with a password', async () => {
    const t = await setupOAuth()
    const { account, cookie } = await oauthOnly(t)
    const refused = await t.call('PATCH', `/accounts/${account.id}`, {
      body: { isLoginIdentity: false },
      cookie,
    })
    expect(refused.status).toBe(409)
    expect(refused.json.error.code).toBe('LAST_LOGIN_METHOD')
    expect((await t.storage.accounts.byId(account.id))!.isLoginIdentity).toBe(true)

    const withPassword = await withTwoAccounts()
    await withPassword.t.call('PATCH', `/accounts/${withPassword.accounts[0]!.id}`, {
      body: { isLoginIdentity: true },
      cookie: withPassword.cookie,
    })
    const ok = await withPassword.t.call('PATCH', `/accounts/${withPassword.accounts[0]!.id}`, {
      body: { isLoginIdentity: false },
      cookie: withPassword.cookie,
    })
    expect(ok.status).toBe(200)
  })

  it('requires a same-origin request', async () => {
    const { t, accounts, cookie } = await withTwoAccounts()
    const r = await t.call('PATCH', `/accounts/${accounts[0]!.id}`, {
      body: { label: 'x' },
      cookie,
      headers: { origin: 'https://evil.example' },
    })
    expect(r.status).toBe(403)
  })
})

describe('DELETE /accounts/:id', () => {
  it('revokes the grant at the provider (refresh token and access token) and forgets the account', async () => {
    const { t, user, accounts, cookie } = await withTwoAccounts()
    const r = await t.call('DELETE', `/accounts/${accounts[0]!.id}`, { cookie })
    expect(r.json).toEqual({ status: 'unlinked' })
    expect(await t.storage.accounts.byId(accounts[0]!.id)).toBeNull()
    expect((await t.storage.accounts.listByUser(user.id)).map((a) => a.id)).toEqual([
      accounts[1]!.id,
    ])
    const revoked = t.mock.calls.filter((c) => c.kind === 'revoke').map((c) => c.params.token)
    expect(revoked).toHaveLength(2)
    expect(revoked[0]).toMatch(/^mock-rt-/)
    expect(revoked[1]).toMatch(/^mock-at-/)
    expect(t.mock.validAccessTokens().some((token) => token === revoked[1])).toBe(false)
  })

  it('still unlinks when the provider cannot be reached, and logs no token', async () => {
    let tester: Tester | undefined
    const t = await setupOAuth(
      {},
      {
        fetch: ((url: string, init?: RequestInit) =>
          String(url).includes('/revoke')
            ? Promise.reject(new TypeError('offline'))
            : tester!.mock.fetch(url, init)) as never,
      },
    )
    tester = t
    const { user, cookie } = await t.passwordUser()
    await t.link(cookie, 'g-1')
    const [account] = await t.storage.accounts.listByUser(user.id)
    const fresh = (
      await t.call('POST', '/sign-in/email', {
        body: { email: 'ada@example.com', password: 'correct horse battery' },
        ip: '198.51.100.99',
      })
    ).response
    const r = await t.call('DELETE', `/accounts/${account!.id}`, { cookie: t.cookieOf(fresh) })
    expect(r.status).toBe(200)
    expect(await t.storage.accounts.byId(account!.id)).toBeNull()
    expect(t.logs.some((l) => l.event === 'account.revoke_failed')).toBe(true)
    expect(JSON.stringify(t.logs)).not.toMatch(/mock-at-|mock-rt-/)
  })

  it('calls the provider only after the account is gone and the user lock is released', async () => {
    // A slow provider (two 10 s timeouts) outlives the 10 s lock: holding the lock across the call
    // let a second unlink pass the last-login-method check while the first was still revoking.
    let tester: Tester | undefined
    let userId = ''
    let accountId = ''
    const seen: Array<{ rowGone: boolean; lockFree: boolean }> = []
    const t = await setupOAuth(
      {},
      {
        fetch: (async (url: string, init?: RequestInit) => {
          if (String(url).includes('/revoke')) {
            seen.push({
              rowGone: (await tester!.storage.accounts.byId(accountId)) === null,
              lockFree: (await tester!.kv.get(`lock:accounts:${userId}`)) === null,
            })
          }
          return tester!.mock.fetch(url, init)
        }) as never,
      },
    )
    tester = t
    const { user, cookie } = await t.passwordUser()
    const linked = await t.link(cookie, 'g-1')
    const [account] = await t.storage.accounts.listByUser(user.id)
    userId = user.id
    accountId = account!.id
    const r = await t.call('DELETE', `/accounts/${accountId}`, { cookie: linked.sessionCookie })
    expect(r.status).toBe(200)
    expect(seen).toHaveLength(2)
    expect(seen.every((s) => s.rowGone && s.lockFree)).toBe(true)
  })

  it('refuses the last way to sign in (S20), then allows it once there is a password', async () => {
    const t = await setupOAuth()
    const { user, account, cookie } = await oauthOnly(t)
    const refused = await t.call('DELETE', `/accounts/${account.id}`, { cookie })
    expect(refused.status).toBe(409)
    expect(refused.json.error.code).toBe('LAST_LOGIN_METHOD')
    expect(await t.storage.accounts.byId(account.id)).not.toBeNull()
    expect(t.mock.calls.filter((c) => c.kind === 'revoke')).toHaveLength(0) // nothing was revoked either

    await t.storage.users.update(user.id, { passwordHash: 'fake$something' })
    expect((await t.call('DELETE', `/accounts/${account.id}`, { cookie })).status).toBe(200)
  })

  it('a data account can always go, even for an OAuth-only user', async () => {
    const t = await setupOAuth()
    const { user, cookie } = await oauthOnly(t)
    const linked = await t.link(cookie, 'g-2')
    const data = (await t.storage.accounts.listByUser(user.id)).find((a) => !a.isLoginIdentity)!
    expect(
      (await t.call('DELETE', `/accounts/${data.id}`, { cookie: linked.sessionCookie })).status,
    ).toBe(200)
  })

  it("answers 404 for accounts that are not the user's, needs a recent login, and runs account.unlinked", async () => {
    const events: unknown[] = []
    const { t, accounts, cookie } = await withTwoAccounts({
      hooks: { 'account.unlinked': (e) => void events.push(e) } as AuthHooks,
    })
    const grace = await t.passwordUser('grace@example.com')
    expect(
      (await t.call('DELETE', `/accounts/${accounts[0]!.id}`, { cookie: grace.cookie })).status,
    ).toBe(404)
    t.clock.advance(11 * 60 * 1000)
    expect(
      (await t.call('DELETE', `/accounts/${accounts[0]!.id}`, { cookie })).json.error.code,
    ).toBe('REAUTH_REQUIRED')
    expect(events).toEqual([])
  })

  it('fires account.unlinked after a successful unlink', async () => {
    const events: unknown[] = []
    const { t, user, accounts, cookie } = await withTwoAccounts({
      hooks: { 'account.unlinked': (e) => void events.push(e) } as AuthHooks,
    })
    await t.call('DELETE', `/accounts/${accounts[0]!.id}`, { cookie })
    expect(events).toEqual([{ userId: user.id, accountId: accounts[0]!.id, provider: 'mock' }])
  })

  it('after unlinking, the vault no longer finds the account', async () => {
    const { t, user, accounts, cookie } = await withTwoAccounts()
    await t.call('DELETE', `/accounts/${accounts[0]!.id}`, { cookie })
    await t.call('DELETE', `/accounts/${accounts[1]!.id}`, { cookie })
    await expect(
      t.auth.vault.getAccessToken({ userId: user.id, provider: 'mock' }),
    ).rejects.toMatchObject({ code: 'ACCOUNT_NOT_FOUND' })
  })
})

describe('auth.api account calls', () => {
  it('list, update and unlink without a session, with the same rules', async () => {
    const { t, user, accounts } = await withTwoAccounts()
    expect((await t.auth.api.listAccounts(user.id)).map((a) => a.id).sort()).toEqual(
      accounts.map((a) => a.id).sort(),
    )
    expect(
      (await t.auth.api.updateAccount(user.id, accounts[0]!.id, { label: 'Renamed' })).label,
    ).toBe('Renamed')
    await expect(
      t.auth.api.updateAccount('someone-else', accounts[0]!.id, { label: 'x' }),
    ).rejects.toMatchObject({ code: 'ACCOUNT_NOT_FOUND' })
    await t.auth.api.unlinkAccount(user.id, accounts[0]!.id)
    expect(await t.storage.accounts.byId(accounts[0]!.id)).toBeNull()
  })

  it('deleteUser revokes every grant before the rows go', async () => {
    const { t, user } = await withTwoAccounts()
    await t.auth.api.deleteUser(user.id)
    expect(t.mock.calls.filter((c) => c.kind === 'revoke')).toHaveLength(4)
    expect(await t.storage.users.byId(user.id)).toBeNull()
    expect(await t.storage.accounts.listByUser(user.id)).toEqual([])
  })
})
