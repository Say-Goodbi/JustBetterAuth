import { Redis } from 'ioredis'
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest'
import { migrate } from '../../src/adapters/drizzle/migrate'
import { drizzleStorage } from '../../src/adapters/drizzle/storage'
import { redisKv } from '../../src/adapters/redis/kv'
import { createAuth } from '../../src/auth/create-auth'
import { bytesToBase64 } from '../../src/crypto/encoding'
import { randomBytes } from '../../src/crypto/random'
import { createMockProvider, type MockUser } from '../../src/testing'
import { createSealer } from '../../src/vault/seal'
import { connect } from './helpers'

const conn = connect(inject('databaseUrl'))
const redis = new Redis(inject('redisUrl'))
const ORIGIN = 'http://localhost:8080'
const vault = { keys: { '1': bytesToBase64(randomBytes(32)) }, activeKeyVersion: 1 }

const mock = await createMockProvider()
const auth = createAuth({
  baseUrl: ORIGIN,
  storage: drizzleStorage(conn.db),
  kv: redisKv(redis),
  vault,
  providers: [mock.provider],
  fetch: mock.fetch as never,
  emailPassword: { breachedPasswordCheck: false },
  logger: () => {},
})

async function get(path: string, cookie?: string, ip = '203.0.113.7') {
  const response = await auth.handler(
    new Request(`${ORIGIN}/api/auth${path}`, { headers: cookie ? { cookie } : {} }),
    { ip },
  )
  return response
}
async function post(path: string, body: unknown, cookie?: string, ip = '203.0.113.7') {
  const response = await auth.handler(
    new Request(`${ORIGIN}/api/auth${path}`, {
      method: 'POST',
      headers: {
        origin: ORIGIN,
        'content-type': 'application/json',
        ...(cookie ? { cookie } : {}),
      },
      body: JSON.stringify(body),
    }),
    { ip },
  )
  const text = await response.text()
  return { response, status: response.status, json: text ? JSON.parse(text) : undefined }
}
const cookieNamed = (response: Response, name: string) =>
  response.headers
    .getSetCookie()
    .find((c) => c.startsWith(`${name}=`))
    ?.split(';')[0]

/** start -> provider authorizes -> callback. `parallel` callbacks of the same flow can be raced. */
async function flow(
  user: MockUser,
  options: { cookie?: string; query?: string; ip?: string } = {},
) {
  const started = await get(`/oauth/mock/start${options.query ?? ''}`, options.cookie, options.ip)
  const location = new URL(started.headers.get('location')!)
  const flowCookie = cookieNamed(started, 'jba_flow')!
  const a = mock.authorize(location, user)
  const callback = (ip = options.ip) =>
    get(
      `/oauth/mock/callback?${new URLSearchParams({ code: a.code, state: a.state, ...(a.iss ? { iss: a.iss } : {}) })}`,
      [flowCookie, options.cookie].filter(Boolean).join('; '),
      ip,
    )
  return { started, callback, state: a.state }
}
const errorCode = (response: Response) =>
  new URL(response.headers.get('location')!).searchParams.get('code')
const ADA: MockUser = { sub: 'g-1', email: 'ada@example.com', name: 'Ada' }

beforeAll(async () => {
  await migrate(conn.db)
})
beforeEach(async () => {
  await conn.client`truncate table jba_user cascade`
  if (redis.options.db !== 15) throw new Error('refusing to FLUSHDB outside logical database 15')
  await redis.flushdb()
})
afterAll(async () => {
  await redis.flushdb()
  redis.disconnect()
  await conn.close()
})

describe('OAuth on real Postgres and Redis', () => {
  it('signs a new user in and stores the tokens only encrypted (S7)', async () => {
    const { callback } = await flow(ADA)
    const response = await callback()
    expect(response.headers.get('location')).toBe(`${ORIGIN}/`)
    const session = cookieNamed(response, 'jba_session')!
    const me = await get('/session', session)
    expect(((await me.json()) as { user: { email: string } }).user.email).toBe('ada@example.com')

    const [row] = await conn.client`select * from jba_account`
    expect(row).toMatchObject({
      provider: 'mock',
      provider_account_id: 'g-1',
      is_login_identity: true,
      status: 'active',
      enc_key_version: 1,
    })
    const dump = JSON.stringify(await conn.client`select * from jba_account`)
    expect(dump).not.toMatch(/mock-at-|mock-rt-/)
    const raw = Buffer.from(row!.access_token_enc as Uint8Array).toString('latin1')
    expect(raw).not.toContain('mock-at-')

    const sealer = createSealer(vault)
    expect(
      await sealer.open({
        rowId: row!.id,
        column: 'access',
        ciphertext: new Uint8Array(row!.access_token_enc),
        keyVersion: 1,
      }),
    ).toMatch(/^mock-at-/)
    expect(
      await sealer.open({
        rowId: row!.id,
        column: 'refresh',
        ciphertext: new Uint8Array(row!.refresh_token_enc),
        keyVersion: 1,
      }),
    ).toMatch(/^mock-rt-/)
  })

  it('lets exactly one of ten simultaneous callbacks for one state succeed (Redis GETDEL)', async () => {
    const { callback } = await flow(ADA)
    const results = await Promise.all(
      Array.from({ length: 10 }, (_, i) => callback(`198.51.100.${i + 1}`)),
    )
    const ok = results.filter((r) => r.headers.get('location') === `${ORIGIN}/`)
    expect(ok).toHaveLength(1)
    expect(results.filter((r) => errorCode(r) === 'OAUTH_STATE_INVALID')).toHaveLength(9)
    expect(await conn.client`select 1 from jba_user`).toHaveLength(1)
  })

  it('creates one user and one account when six browsers sign in as the same new person at once', async () => {
    const flows = await Promise.all(
      Array.from({ length: 6 }, (_, i) => flow(ADA, { ip: `198.51.100.${i + 1}` })),
    )
    const results = await Promise.all(flows.map((f, i) => f.callback(`198.51.100.${i + 1}`)))
    expect(results.every((r) => r.headers.get('location') === `${ORIGIN}/`)).toBe(true)
    expect(await conn.client`select 1 from jba_user`).toHaveLength(1)
    expect(await conn.client`select 1 from jba_account`).toHaveLength(1)
    expect(await conn.client`select 1 from jba_session`).toHaveLength(6)
  })

  it('applies the takeover guard in one transaction on a pre-registered, unverified account (S17)', async () => {
    await post('/sign-up/email', {
      email: 'ada@example.com',
      password: 'attacker chosen passphrase',
    })
    const [user] = await conn.client`select id, password_hash from jba_user`
    expect(user!.password_hash).not.toBeNull()
    await conn.client`insert into jba_session (id, user_id, token_hash, expires_at, absolute_expires_at, created_at, last_seen_at, amr)
      values (gen_random_uuid(), ${user!.id}, ${Buffer.alloc(32, 7)}, now() + interval '1 day', now() + interval '2 days', now(), now(), '{pwd}')`
    expect(await conn.client`select 1 from jba_session`).toHaveLength(1)
    expect(await conn.client`select 1 from jba_verification`).toHaveLength(1)

    const { callback } = await flow(ADA)
    const response = await callback()
    expect(response.headers.get('location')).toBe(`${ORIGIN}/`)

    const [after] = await conn.client`select password_hash, email_verified_at from jba_user`
    expect(after).toMatchObject({ password_hash: null })
    expect(after!.email_verified_at).not.toBeNull()
    expect(await conn.client`select 1 from jba_verification`).toHaveLength(0)
    expect(await conn.client`select 1 from jba_session`).toHaveLength(1) // only the provider session
    expect(await conn.client`select 1 from jba_account where user_id = ${user!.id}`).toHaveLength(1)
  })

  it('refuses a second sign-in account for the same provider through the partial unique index', async () => {
    await (await flow(ADA)).callback()
    const r = await (await flow({ ...ADA, sub: 'g-2' })).callback()
    expect(errorCode(r)).toBe('ACCOUNT_NOT_LOGIN_IDENTITY')
    expect(await conn.client`select 1 from jba_account`).toHaveLength(1)
  })

  it('links several accounts to a signed-in user and refuses one that is already taken (S19)', async () => {
    await post('/sign-up/email', {
      email: 'grace@example.com',
      password: 'a long enough passphrase',
    })
    await conn.client`update jba_user set email_verified_at = now()`
    const signedIn = await post('/sign-in/email', {
      email: 'grace@example.com',
      password: 'a long enough passphrase',
    })
    let cookie = cookieNamed(signedIn.response, 'jba_session')!

    for (const sub of ['l-1', 'l-2']) {
      const f = await flow(
        { sub, email: `${sub}@provider.example` },
        { cookie, query: '?intent=link' },
      )
      const r = await f.callback()
      expect(r.headers.get('location')).toBe(`${ORIGIN}/`)
      cookie = cookieNamed(r, 'jba_session')!
    }
    expect(
      await conn.client`select 1 from jba_account where is_login_identity = false`,
    ).toHaveLength(2)

    // a second user cannot claim an account that is already linked
    await post(
      '/sign-up/email',
      { email: 'linus@example.com', password: 'a long enough passphrase' },
      undefined,
      '198.51.100.20',
    )
    await conn.client`update jba_user set email_verified_at = now() where email = 'linus@example.com'`
    const other = await post(
      '/sign-in/email',
      { email: 'linus@example.com', password: 'a long enough passphrase' },
      undefined,
      '198.51.100.21',
    )
    const f = await flow(
      { sub: 'l-1', email: 'l-1@provider.example' },
      {
        cookie: cookieNamed(other.response, 'jba_session')!,
        query: '?intent=link',
        ip: '198.51.100.21',
      },
    )
    expect(errorCode(await f.callback('198.51.100.21'))).toBe('ACCOUNT_OWNED_BY_OTHER_USER')
    expect(await conn.client`select 1 from jba_account`).toHaveLength(2)
  })

  it('strips control characters from provider text before it reaches Postgres', async () => {
    const r = await (
      await flow({ sub: 'n-1', email: 'nul@example.com', name: 'Ada\u0000 L\u0007' })
    ).callback()
    expect(r.headers.get('location')).toBe(`${ORIGIN}/`)
    const [user] = await conn.client`select name from jba_user`
    expect(user!.name).toBe('Ada L')
  })
})
