import { Redis } from 'ioredis'
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest'
import { migrate } from '../../src/adapters/drizzle/migrate'
import { drizzleStorage } from '../../src/adapters/drizzle/storage'
import { redisKv } from '../../src/adapters/redis/kv'
import { createAuth } from '../../src/auth/create-auth'
import { bytesToBase64 } from '../../src/crypto/encoding'
import { randomBytes } from '../../src/crypto/random'
import { base32Decode } from '../../src/twofactor/base32'
import { hotp, stepAt } from '../../src/twofactor/totp'
import { createSealer } from '../../src/vault/seal'
import { connect } from './helpers'

const conn = connect(inject('databaseUrl'))
const redis = new Redis(inject('redisUrl'))
const ORIGIN = 'http://localhost:8080'
const vault = { keys: { '1': bytesToBase64(randomBytes(32)) }, activeKeyVersion: 1 }
const auth = createAuth({
  baseUrl: ORIGIN,
  storage: drizzleStorage(conn.db),
  kv: redisKv(redis),
  vault,
  emailPassword: { breachedPasswordCheck: false },
  logger: () => {},
})

let counter = 0
const nextIp = () => `198.51.100.${(counter++ % 250) + 1}`

async function call(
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
    { ip: options.ip ?? nextIp() },
  )
  const text = await response.text()
  return { response, status: response.status, json: text ? JSON.parse(text) : undefined }
}
const sessionOf = (response: Response) =>
  response.headers
    .getSetCookie()
    .find((c) => c.startsWith('jba_session='))
    ?.split(';')[0]!
const code = async (secret: string, steps = 0) =>
  hotp(base32Decode(secret), stepAt(new Date()) + steps)

const PASSWORD = 'a long enough passphrase'
async function signedInUser(email = 'ada@example.com') {
  await call('POST', '/sign-up/email', { body: { email, password: PASSWORD } })
  await conn.client`update jba_user set email_verified_at = now() where email = ${email}`
  const r = await call('POST', '/sign-in/email', { body: { email, password: PASSWORD } })
  const [user] = await conn.client`select id from jba_user where email = ${email}`
  return { userId: user!.id as string, cookie: sessionOf(r.response) }
}
async function enable(cookie: string) {
  const enabled = await call('POST', '/two-factor/enable', { body: { password: PASSWORD }, cookie })
  const confirmed = await call('POST', '/two-factor/confirm', {
    body: { code: await code(enabled.json.secret) },
    cookie,
  })
  return {
    secret: enabled.json.secret as string,
    backupCodes: confirmed.json.backupCodes as string[],
    cookie: sessionOf(confirmed.response),
  }
}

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

describe('two-factor on real Postgres and Redis', () => {
  it('enrolls with a sealed secret, hashed backup codes, and signs in through a challenge in Redis', async () => {
    const { userId, cookie } = await signedInUser()
    const enabled = await enable(cookie)
    expect(enabled.backupCodes).toHaveLength(10)

    const [row] = await conn.client`select * from jba_two_factor where user_id = ${userId}`
    expect(row!.confirmed_at).not.toBeNull()
    expect(Buffer.from(row!.secret_enc as Uint8Array).toString('latin1')).not.toContain(
      enabled.secret,
    )
    const sealer = createSealer(vault)
    expect(
      await sealer.open({
        rowId: userId,
        column: 'totp',
        ciphertext: new Uint8Array(row!.secret_enc),
        keyVersion: 1,
      }),
    ).toBe(enabled.secret)
    expect(JSON.stringify(await conn.client`select * from jba_backup_code`)).not.toContain(
      enabled.backupCodes[0]!.replaceAll('-', ''),
    )

    const login = await call('POST', '/sign-in/email', {
      body: { email: 'ada@example.com', password: PASSWORD },
    })
    expect(login.json.twoFactorRequired).toBe(true)
    expect(await redis.keys('jba:mfa:*')).toHaveLength(1)

    // the confirming code is spent; the next step's code works
    expect(
      (
        await call('POST', '/two-factor/verify', {
          body: { challenge: login.json.challenge, code: await code(enabled.secret) },
        })
      ).status,
    ).toBe(401)
    const next = await call('POST', '/two-factor/verify', {
      body: { challenge: login.json.challenge, code: await code(enabled.secret, 1) },
    })
    expect(next.status).toBe(200)
    expect(await redis.keys('jba:mfa:*')).toEqual([])
    const [session] =
      await conn.client`select amr from jba_session order by created_at desc limit 1`
    expect(session!.amr).toEqual(['pwd', 'totp'])
  })

  it('lets one of ten simultaneous sign-ins with the same code through (the step compare-and-set in SQL)', async () => {
    const { cookie } = await signedInUser()
    const enabled = await enable(cookie)
    const challenges = await Promise.all(
      Array.from(
        { length: 10 },
        async () =>
          (
            await call('POST', '/sign-in/email', {
              body: { email: 'ada@example.com', password: PASSWORD },
            })
          ).json.challenge as string,
      ),
    )
    const fresh = await code(enabled.secret, 1)
    const results = await Promise.all(
      challenges.map((challenge) =>
        call('POST', '/two-factor/verify', { body: { challenge, code: fresh } }),
      ),
    )
    expect(results.filter((r) => r.status === 200)).toHaveLength(1)
  })

  it('lets one of ten simultaneous uses of a backup code through (the conditional update in SQL)', async () => {
    const { userId, cookie } = await signedInUser()
    const enabled = await enable(cookie)
    const challenges = await Promise.all(
      Array.from(
        { length: 10 },
        async () =>
          (
            await call('POST', '/sign-in/email', {
              body: { email: 'ada@example.com', password: PASSWORD },
            })
          ).json.challenge as string,
      ),
    )
    const results = await Promise.all(
      challenges.map((challenge) =>
        call('POST', '/two-factor/verify', {
          body: { challenge, backupCode: enabled.backupCodes[0] },
        }),
      ),
    )
    expect(results.filter((r) => r.status === 200)).toHaveLength(1)
    expect(
      await conn.client`select 1 from jba_backup_code where user_id = ${userId} and used_at is null`,
    ).toHaveLength(9)
  })

  it('regenerating codes swaps the set; two regenerations at once leave exactly ten', async () => {
    const { userId, cookie } = await signedInUser()
    const enabled = await enable(cookie)
    await Promise.all([
      call('POST', '/two-factor/backup-codes', {
        body: { password: PASSWORD },
        cookie: enabled.cookie,
      }),
      call('POST', '/two-factor/backup-codes', {
        body: { password: PASSWORD },
        cookie: enabled.cookie,
      }),
    ])
    expect(await conn.client`select 1 from jba_backup_code where user_id = ${userId}`).toHaveLength(
      10,
    )
  })

  it("disabling removes the rows; a password reset of an unverified address removes a squatter's enrollment", async () => {
    const { userId, cookie } = await signedInUser()
    const enabled = await enable(cookie)
    expect(
      (
        await call('POST', '/two-factor/disable', {
          body: { password: PASSWORD },
          cookie: enabled.cookie,
        })
      ).status,
    ).toBe(200)
    expect(await conn.client`select 1 from jba_two_factor`).toHaveLength(0)
    expect(await conn.client`select 1 from jba_backup_code`).toHaveLength(0)

    // a squatter: unverified address with an enrollment
    await call('POST', '/sign-up/email', {
      body: { email: 'victim@example.com', password: PASSWORD },
    })
    const [victim] = await conn.client`select id from jba_user where email = 'victim@example.com'`
    await conn.client`insert into jba_two_factor (user_id, secret_enc, enc_key_version, confirmed_at, created_at) values (${victim!.id}, ${Buffer.alloc(40)}, 1, now(), now())`
    await conn.client`update jba_user set two_factor_enabled = true where id = ${victim!.id}`
    // the reset link is emailed; issue one directly the way the route does, through the real flow
    const mails: Array<{ url?: string }> = []
    const capturing = createAuth({
      baseUrl: ORIGIN,
      storage: drizzleStorage(conn.db),
      kv: redisKv(redis),
      vault,
      emailPassword: { breachedPasswordCheck: false },
      sendEmail: async (message) => void mails.push(message),
      logger: () => {},
    })
    await capturing.handler(
      new Request(`${ORIGIN}/api/auth/password/forgot`, {
        method: 'POST',
        headers: { origin: ORIGIN, 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'victim@example.com' }),
      }),
      { ip: nextIp() },
    )
    await expect.poll(() => mails.length).toBe(1)
    const token = new URL(mails[0]!.url!).searchParams.get('token')!
    expect(
      (
        await call('POST', '/password/reset', {
          body: { token, newPassword: 'my own new passphrase' },
        })
      ).status,
    ).toBe(200)
    expect(
      await conn.client`select 1 from jba_two_factor where user_id = ${victim!.id}`,
    ).toHaveLength(0)
    expect(
      (await conn.client`select two_factor_enabled from jba_user where id = ${victim!.id}`)[0]!
        .two_factor_enabled,
    ).toBe(false)
    expect(userId).toBeDefined()
  })
})
