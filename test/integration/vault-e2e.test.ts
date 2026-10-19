import { Redis } from 'ioredis'
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest'
import { migrate } from '../../src/adapters/drizzle/migrate'
import { drizzleStorage } from '../../src/adapters/drizzle/storage'
import { redisKv } from '../../src/adapters/redis/kv'
import { createAuth } from '../../src/auth/create-auth'
import { bytesToBase64 } from '../../src/crypto/encoding'
import { randomBytes } from '../../src/crypto/random'
import { createFakeClock, createMockProvider } from '../../src/testing'
import { connect } from './helpers'

const conn = connect(inject('databaseUrl'))
const redis = new Redis(inject('redisUrl'))
const ORIGIN = 'http://localhost:8080'
const key1 = bytesToBase64(randomBytes(32))
const clock = createFakeClock()
const mock = await createMockProvider({ clock: clock.now })

/** Two server instances: same Postgres, same Redis, one provider. */
const instance = (
  vault: { keys: Record<string, string>; activeKeyVersion: number } = {
    keys: { '1': key1 },
    activeKeyVersion: 1,
  },
) =>
  createAuth({
    baseUrl: ORIGIN,
    storage: drizzleStorage(conn.db),
    kv: redisKv(redis),
    vault,
    providers: [mock.provider],
    fetch: mock.fetch as never,
    clock: clock.now,
    emailPassword: { breachedPasswordCheck: false },
    logger: () => {},
  })
const a = instance()
const b = instance()

type Auth = ReturnType<typeof instance>
async function call(
  auth: Auth,
  method: string,
  path: string,
  options: { body?: unknown; cookie?: string; ip?: string } = {},
) {
  const response = await auth.handler(
    new Request(`${ORIGIN}/api/auth${path}`, {
      method,
      headers: {
        origin: ORIGIN,
        ...(options.body ? { 'content-type': 'application/json' } : {}),
        ...(options.cookie ? { cookie: options.cookie } : {}),
      },
      body: options.body ? JSON.stringify(options.body) : null,
    }),
    { ip: options.ip ?? '203.0.113.7' },
  )
  const text = await response.text()
  return {
    response,
    status: response.status,
    json: text && response.status !== 302 ? JSON.parse(text) : undefined,
  }
}
const cookieNamed = (response: Response, name: string) =>
  response.headers
    .getSetCookie()
    .find((c) => c.startsWith(`${name}=`))
    ?.split(';')[0]

async function signedInUserWithAccounts(subs: string[]) {
  await call(a, 'POST', '/sign-up/email', {
    body: { email: 'ada@example.com', password: 'a long enough passphrase' },
  })
  await conn.client`update jba_user set email_verified_at = now()`
  const signedIn = await call(a, 'POST', '/sign-in/email', {
    body: { email: 'ada@example.com', password: 'a long enough passphrase' },
  })
  let cookie = cookieNamed(signedIn.response, 'jba_session')!
  for (const sub of subs) {
    const started = await call(a, 'GET', '/oauth/mock/start?intent=link', { cookie })
    const authorized = mock.authorize(new URL(started.response.headers.get('location')!), {
      sub,
      email: `${sub}@provider.example`,
    })
    const flowCookie = cookieNamed(started.response, 'jba_flow')!
    const done = await call(
      a,
      'GET',
      `/oauth/mock/callback?${new URLSearchParams({ code: authorized.code, state: authorized.state, iss: authorized.iss! })}`,
      { cookie: `${flowCookie}; ${cookie}` },
    )
    cookie = cookieNamed(done.response, 'jba_session')!
  }
  const [user] = await conn.client`select id from jba_user`
  return { userId: user!.id as string, cookie }
}
const refreshCalls = () => mock.calls.filter((c) => c.kind === 'refresh').length

beforeAll(async () => {
  await migrate(conn.db)
})
beforeEach(async () => {
  await conn.client`truncate table jba_user cascade`
  if (redis.options.db !== 15) throw new Error('refusing to FLUSHDB outside logical database 15')
  await redis.flushdb()
  mock.calls.length = 0
  mock.knobs.delayRefreshMs = 0
})
afterAll(async () => {
  await redis.flushdb()
  redis.disconnect()
  await conn.close()
})

describe('the vault on real Postgres and Redis', () => {
  it('twenty simultaneous callers on two server instances cause one provider refresh (S11)', async () => {
    const { userId } = await signedInUserWithAccounts(['g-1'])
    mock.knobs.delayRefreshMs = 150
    clock.advance(3600 * 1000)
    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        (i % 2 ? a : b).vault.getAccessToken({ userId, provider: 'mock' }),
      ),
    )
    expect(refreshCalls()).toBe(1)
    expect(new Set(results.map((r) => r.token)).size).toBe(1)
    expect(await redis.keys('jba:lock:refresh:*')).toEqual([]) // the lock was released
    const [row] = await conn.client`select status, last_refreshed_at from jba_account`
    expect(row).toMatchObject({ status: 'active' })
    expect(row!.last_refreshed_at).not.toBeNull()
  })

  it('a rejected refresh token marks the account needs_reauth in Postgres (S14)', async () => {
    const { userId } = await signedInUserWithAccounts(['g-1'])
    clock.advance(3600 * 1000)
    mock.failNextRefreshWith('invalid_grant')
    await expect(a.vault.getAccessToken({ userId, provider: 'mock' })).rejects.toMatchObject({
      code: 'NEEDS_REAUTH',
    })
    expect((await conn.client`select status from jba_account`)[0]!.status).toBe('needs_reauth')
    await expect(b.vault.getAccessToken({ userId, provider: 'mock' })).rejects.toMatchObject({
      code: 'NEEDS_REAUTH',
    })
  })

  it('rewrites every row under a new key in batches, and the old key can then go (S9)', async () => {
    const { userId } = await signedInUserWithAccounts(['g-1', 'g-2', 'g-3'])
    const key2 = bytesToBase64(randomBytes(32))
    const rotated = instance({ keys: { '1': key1, '2': key2 }, activeKeyVersion: 2 })
    expect(await rotated.vault.reencryptAll({ batchSize: 2 })).toEqual({ rewritten: 3 })
    expect(
      (await conn.client`select distinct enc_key_version from jba_account`).map(
        (r) => r.enc_key_version,
      ),
    ).toEqual([2])
    const only2 = instance({ keys: { '2': key2 }, activeKeyVersion: 2 })
    const accounts = await a.api.listAccounts(userId)
    for (const account of accounts) {
      await expect(
        only2.vault.getAccessToken({ userId, provider: 'mock', accountId: account.id }),
      ).resolves.toBeDefined()
    }
  })

  it('unlinking revokes at the provider and deletes the row; the last sign-in account is protected (S20)', async () => {
    const { userId, cookie } = await signedInUserWithAccounts(['g-1', 'g-2'])
    const accounts = await a.api.listAccounts(userId)
    const removed = await call(a, 'DELETE', `/accounts/${accounts[0]!.id}`, { cookie })
    expect(removed.status).toBe(200)
    expect(await conn.client`select 1 from jba_account`).toHaveLength(1)
    expect(mock.calls.filter((c) => c.kind === 'revoke')).toHaveLength(2)

    // a user without a password whose only sign-in account this is
    await conn.client`update jba_user set password_hash = null`
    await conn.client`update jba_account set is_login_identity = true`
    const refused = await call(a, 'DELETE', `/accounts/${accounts[1]!.id}`, { cookie })
    expect(refused.status).toBe(409)
    expect(refused.json.error.code).toBe('LAST_LOGIN_METHOD')
    expect(await conn.client`select 1 from jba_account`).toHaveLength(1)
  })

  it('the partial unique index backs the one-sign-in-account-per-provider rule on PATCH', async () => {
    const { userId, cookie } = await signedInUserWithAccounts(['g-1', 'g-2'])
    const [first, second] = await a.api.listAccounts(userId)
    expect(
      (
        await call(a, 'PATCH', `/accounts/${first!.id}`, {
          body: { isLoginIdentity: true },
          cookie,
        })
      ).status,
    ).toBe(200)
    const r = await call(a, 'PATCH', `/accounts/${second!.id}`, {
      body: { isLoginIdentity: true },
      cookie,
    })
    expect(r.status).toBe(400)
    expect(await conn.client`select 1 from jba_account where is_login_identity`).toHaveLength(1)
  })
})
