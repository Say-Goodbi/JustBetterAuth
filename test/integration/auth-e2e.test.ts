import { Redis } from 'ioredis'
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest'
import { migrate } from '../../src/adapters/drizzle/migrate'
import { drizzleStorage } from '../../src/adapters/drizzle/storage'
import { redisKv } from '../../src/adapters/redis/kv'
import { createAuth } from '../../src/auth/create-auth'
import { SIGN_UP_IP_RULE } from '../../src/auth/routes/sign-up'
import type { EmailMessage } from '../../src/auth/types'
import { bytesToBase64 } from '../../src/crypto/encoding'
import { randomBytes } from '../../src/crypto/random'
import { connect } from './helpers'

const conn = connect(inject('databaseUrl'))
const redis = new Redis(inject('redisUrl'))
const ORIGIN = 'http://localhost:8080'

const mails: EmailMessage[] = []
const auth = createAuth({
  baseUrl: ORIGIN,
  storage: drizzleStorage(conn.db),
  kv: redisKv(redis),
  vault: { keys: { '1': bytesToBase64(randomBytes(32)) }, activeKeyVersion: 1 },
  emailPassword: { breachedPasswordCheck: false }, // real argon2id, no network
  sendEmail: async (message) => {
    mails.push(message)
  },
})

async function call(
  method: string,
  path: string,
  body?: unknown,
  cookie?: string,
  ip = '203.0.113.7',
) {
  const response = await auth.handler(
    new Request(`${ORIGIN}/api/auth${path}`, {
      method,
      headers: {
        origin: ORIGIN,
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        ...(cookie ? { cookie } : {}),
      },
      body: body === undefined ? null : JSON.stringify(body),
    }),
    { ip },
  )
  const text = await response.text()
  return { response, status: response.status, json: text ? JSON.parse(text) : undefined }
}

beforeAll(async () => {
  await migrate(conn.db)
})

beforeEach(async () => {
  mails.length = 0
  await conn.client`truncate table jba_user cascade`
  if (redis.options.db !== 15) throw new Error('refusing to FLUSHDB outside logical database 15')
  await redis.flushdb()
})

afterAll(async () => {
  await redis.flushdb()
  redis.disconnect()
  await conn.close()
})

const creds = { email: 'ada@example.com', password: 'a long enough passphrase' }

describe('sign-up, verification, sign-in and sign-out on real Postgres and Redis', () => {
  it('runs the whole journey', async () => {
    expect((await call('POST', '/sign-up/email', { ...creds, name: 'Ada' })).json).toEqual({
      status: 'verification_sent',
    })
    await expect.poll(() => mails.length).toBe(1)

    expect((await call('POST', '/sign-in/email', creds)).json.error.code).toBe('EMAIL_NOT_VERIFIED')

    const token = new URL(mails[0]!.url!).searchParams.get('token')!
    expect((await call('POST', '/email/verify', { token })).status).toBe(200)

    const signedIn = await call('POST', '/sign-in/email', creds)
    expect(signedIn.status).toBe(200)
    const cookie = signedIn.response.headers.getSetCookie()[0]!.split(';')[0]!

    const session = await call('GET', '/session', undefined, cookie)
    expect(session.json.user).toMatchObject({
      email: 'ada@example.com',
      name: 'Ada',
      emailVerified: true,
    })

    const [stored] = await conn.client`select ip, user_agent, amr from jba_session`
    expect(stored).toMatchObject({ ip: '203.0.113.7', amr: ['pwd'] })

    await call('POST', '/sign-out', undefined, cookie)
    expect((await call('GET', '/session', undefined, cookie)).json).toBeNull()
    expect(await conn.client`select 1 from jba_session`).toHaveLength(0)
  })

  it('stores a verification token only as a hash, and never the password', async () => {
    await call('POST', '/sign-up/email', creds)
    await expect.poll(() => mails.length).toBe(1)
    const token = new URL(mails[0]!.url!).searchParams.get('token')!
    const dump = JSON.stringify(await conn.client`select * from jba_verification`)
    expect(dump).not.toContain(token)
    const users = JSON.stringify(await conn.client`select * from jba_user`)
    expect(users).not.toContain(creds.password)
    expect(users).toContain('$argon2id$')
  })

  it('creates one user when the same address signs up many times at once', async () => {
    const results = await Promise.all(
      Array.from({ length: 4 }, () => call('POST', '/sign-up/email', creds)),
    )
    expect(results.map((r) => r.status)).toEqual([200, 200, 200, 200])
    expect(await conn.client`select 1 from jba_user`).toHaveLength(1)
    // One verification mail. The per-address cap (3 an hour) lets three of the four requests send a
    // notice to the owner, and which three depends on the race: when the request that created the
    // user was the capped one, three notices go out plus the verification mail.
    await expect.poll(() => mails.length).toBeGreaterThanOrEqual(3)
    expect(mails.filter((m) => m.type === 'verify_email')).toHaveLength(1)
    expect(mails.filter((m) => m.type === 'signup_existing_account').length).toBeLessThanOrEqual(3)
  })

  it('lets exactly one of ten concurrent requests use a verification token', async () => {
    await call('POST', '/sign-up/email', creds)
    await expect.poll(() => mails.length).toBe(1)
    const token = new URL(mails[0]!.url!).searchParams.get('token')!
    const results = await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        call('POST', '/email/verify', { token }, undefined, `198.51.100.${i + 1}`),
      ),
    )
    expect(results.filter((r) => r.status === 200)).toHaveLength(1)
    expect(results.filter((r) => r.status === 400)).toHaveLength(9)
  })

  it('rate limits through Redis, shared by every instance that uses it', async () => {
    for (let i = 0; i < SIGN_UP_IP_RULE.limit; i++)
      await call('POST', '/sign-up/email', { ...creds, email: `u${i}@example.com` })
    expect(
      (await call('POST', '/sign-up/email', { ...creds, email: 'u9@example.com' })).status,
    ).toBe(429)
    const keys = await redis.keys('jba:rl:*')
    expect(keys.length).toBeGreaterThan(0)
  })

  it('answers a NUL character in the name with a validation error, not a server error', async () => {
    const r = await call('POST', '/sign-up/email', { ...creds, name: 'Ada\u0000Lovelace' })
    expect(r.status).toBe(400)
    expect(r.json.error.code).toBe('VALIDATION_ERROR')
  })
})

describe('password reset, change and session management on real Postgres and Redis', () => {
  const NEW = 'a brand new passphrase'

  async function verifiedUser() {
    await call('POST', '/sign-up/email', creds)
    await expect.poll(() => mails.length).toBe(1)
    const token = new URL(mails[0]!.url!).searchParams.get('token')!
    await call('POST', '/email/verify', { token })
    mails.length = 0
  }

  it('resets a forgotten password: one winner among ten at once, every session ended', async () => {
    await verifiedUser()
    const signedIn = await call('POST', '/sign-in/email', creds)
    const cookie = signedIn.response.headers.getSetCookie()[0]!.split(';')[0]!

    await call('POST', '/password/forgot', { email: creds.email })
    await expect.poll(() => mails.length).toBe(1)
    const token = new URL(mails[0]!.url!).searchParams.get('token')!

    const results = await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        call(
          'POST',
          '/password/reset',
          { token, newPassword: NEW },
          undefined,
          `198.51.100.${i + 1}`,
        ),
      ),
    )
    expect(results.filter((r) => r.status === 200)).toHaveLength(1)
    expect(results.filter((r) => r.status === 400)).toHaveLength(9)

    expect((await call('GET', '/session', undefined, cookie)).json).toBeNull()
    expect(await conn.client`select 1 from jba_session`).toHaveLength(0)
    expect(
      (
        await call(
          'POST',
          '/sign-in/email',
          { ...creds, password: NEW },
          undefined,
          '198.51.100.50',
        )
      ).status,
    ).toBe(200)
  })

  it('changes the password, rotating the session and ending the others', async () => {
    await verifiedUser()
    const first = await call('POST', '/sign-in/email', creds)
    await call('POST', '/sign-in/email', creds, undefined, '198.51.100.2')
    const cookie = first.response.headers.getSetCookie()[0]!.split(';')[0]!

    const changed = await call(
      'POST',
      '/password/change',
      { currentPassword: creds.password, newPassword: NEW },
      cookie,
    )
    expect(changed.status).toBe(200)
    const fresh = changed.response.headers.getSetCookie()[0]!.split(';')[0]!
    expect(fresh).not.toBe(cookie)
    expect((await call('GET', '/session', undefined, cookie)).json).toBeNull()
    expect((await call('GET', '/session', undefined, fresh)).json.user.email).toBe(creds.email)
    expect(await conn.client`select 1 from jba_session`).toHaveLength(1)
  })

  it('lists and revokes sessions, and cleanup deletes what expired', async () => {
    await verifiedUser()
    const a = await call('POST', '/sign-in/email', creds)
    await call('POST', '/sign-in/email', creds, undefined, '198.51.100.2')
    const cookie = a.response.headers.getSetCookie()[0]!.split(';')[0]!

    const listed = await call('GET', '/sessions', undefined, cookie)
    expect(listed.json.sessions).toHaveLength(2)
    const other = listed.json.sessions.find((s: { current: boolean }) => !s.current)
    expect((await call('DELETE', `/sessions/${other.id}`, undefined, cookie)).status).toBe(200)
    expect((await call('DELETE', `/sessions/${other.id}`, undefined, cookie)).status).toBe(404)
    expect((await call('DELETE', '/sessions/not-a-uuid', undefined, cookie)).status).toBe(404)

    await call('POST', '/password/forgot', { email: creds.email }) // leaves one live link
    // The link is written off the response path (no timing difference for unknown addresses):
    // it exists once its email has gone out.
    await expect.poll(() => mails.some((m) => m.type === 'reset_password')).toBe(true)
    const expiredIn = new Date(Date.now() + 40 * 24 * 3600 * 1000)
    const swept = await auth.api.cleanup(expiredIn)
    expect(swept.sessions).toBe(1)
    expect(swept.verifications).toBe(1)
    expect(await conn.client`select 1 from jba_session`).toHaveLength(0)
  })
})
