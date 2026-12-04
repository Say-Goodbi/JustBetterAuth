import { describe, expect, it, vi } from 'vitest'
import { sha1, sha256 } from '../../src/crypto/hash'
import { bytesToHex } from '../../src/crypto/encoding'
import { GOOD_PASSWORD, setup } from './helpers'

const signUpBody = { email: 'Ada@Example.com', password: GOOD_PASSWORD, name: 'Ada' }

describe('POST /sign-up/email', () => {
  it('creates an unverified user with a hashed password and emails a verification link', async () => {
    const t = setup()
    const { status, json } = await t.call('POST', '/sign-up/email', { body: signUpBody })
    expect(status).toBe(200)
    expect(json).toEqual({ status: 'verification_sent' })

    const user = await t.storage.users.byEmail('ada@example.com')
    expect(user).toMatchObject({ name: 'Ada', emailVerifiedAt: null, twoFactorEnabled: false })
    expect(user!.passwordHash).not.toBe(GOOD_PASSWORD)

    await t.mailed()
    const mail = t.mails[0]!
    expect(mail).toMatchObject({ type: 'verify_email', to: 'ada@example.com' })
    const url = new URL(mail.url!)
    expect(url.origin + url.pathname).toBe('http://localhost:8080/verify-email')
    expect(url.searchParams.get('token')).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(mail.expiresAt!.getTime()).toBe(t.clock.now().getTime() + 24 * 3600 * 1000)
  })

  it('does not store the emailed token, only its hash', async () => {
    const t = setup()
    await t.call('POST', '/sign-up/email', { body: signUpBody })
    await t.mailed()
    const token = new URL(t.mails[0]!.url!).searchParams.get('token')!
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    const row = await t.storage.verifications.consumeByTokenHash(
      await sha256(token),
      'verify_email',
      t.clock.now(),
    )
    expect(row?.userId).toBe(user.id)
  })

  it('answers identically for an address that is already registered, and tells its owner by email', async () => {
    const t = setup()
    const first = await t.call('POST', '/sign-up/email', { body: signUpBody })
    await t.mailed()
    const hashesAfterFirst = t.calls.hash

    const second = await t.call('POST', '/sign-up/email', {
      body: { ...signUpBody, name: 'Mallory' },
    })
    expect(second.status).toBe(first.status)
    expect(second.json).toEqual(first.json)
    expect(t.calls.hash).toBe(hashesAfterFirst + 1) // the same amount of work as a new address

    await t.mailed(2)
    expect(t.mails[1]).toMatchObject({ type: 'signup_existing_account', to: 'ada@example.com' })
    expect(t.mails[1]!.url).toBeUndefined()
    expect((await t.storage.users.byEmail('ada@example.com'))!.name).toBe('Ada') // untouched
  })

  it('creates one user when the same address signs up twice at once', async () => {
    const t = setup()
    const results = await Promise.all([
      t.call('POST', '/sign-up/email', { body: signUpBody }),
      t.call('POST', '/sign-up/email', { body: signUpBody }),
    ])
    expect(results.map((r) => r.status)).toEqual([200, 200])
    await t.mailed(2)
    expect(t.mails.map((m) => m.type).sort()).toEqual(['signup_existing_account', 'verify_email'])
  })

  it('rejects weak and blank passwords and malformed emails, without echoing them', async () => {
    const t = setup()
    const short = await t.call('POST', '/sign-up/email', {
      body: { email: 'a@b.co', password: 'short' },
    })
    expect(short.status).toBe(400)
    expect(short.json.error.code).toBe('WEAK_PASSWORD')
    const bad = await t.call('POST', '/sign-up/email', {
      body: { email: 'not an email', password: GOOD_PASSWORD },
    })
    expect(bad.json.error.code).toBe('VALIDATION_ERROR')
    const shape = await t.call('POST', '/sign-up/email', {
      body: { email: 5, password: 'secret-value-12345' },
    })
    expect(shape.json.error.code).toBe('VALIDATION_ERROR')
    expect(shape.text).not.toContain('secret-value-12345')
    expect(shape.json.error.details.issues).toEqual([{ path: 'email', code: 'invalid_type' }])
  })

  it('refuses a password found in a breach, and fails open when the service is down', async () => {
    const hex = bytesToHex(await sha1(GOOD_PASSWORD)).toUpperCase()
    const hibp = vi.fn(async (_url: string) => new Response(`${hex.slice(5)}:42\r\nAAAAA:1`))
    const t = setup({ fetch: hibp as never, emailPassword: { breachedPasswordCheck: 'hibp' } })
    const refused = await t.call('POST', '/sign-up/email', { body: signUpBody })
    expect(refused.json.error.code).toBe('BREACHED_PASSWORD')
    expect(await t.storage.users.byEmail('ada@example.com')).toBeNull()
    expect(String(hibp.mock.calls[0]![0])).toBe(
      `https://api.pwnedpasswords.com/range/${hex.slice(0, 5)}`,
    )

    const down = vi.fn(async () => Response.error())
    const u = setup({ fetch: down as never, emailPassword: { breachedPasswordCheck: 'hibp' } })
    expect((await u.call('POST', '/sign-up/email', { body: signUpBody })).status).toBe(200)
    expect(u.logs.filter((l) => l.event === 'password.breach_check_unavailable')).toHaveLength(1)
  })

  it('limits sign-ups per client address, and answers 429 with Retry-After', async () => {
    const t = setup()
    // 20 an hour: a class or an office behind one address can still sign up together
    for (let i = 0; i < 20; i++) {
      const r = await t.call('POST', '/sign-up/email', {
        body: { email: `u${i}@example.com`, password: GOOD_PASSWORD },
      })
      expect(r.status).toBe(200)
    }
    const limited = await t.call('POST', '/sign-up/email', {
      body: { email: 'u9@example.com', password: GOOD_PASSWORD },
    })
    expect(limited.status).toBe(429)
    expect(limited.json.error.code).toBe('RATE_LIMITED')
    expect(Number(limited.response.headers.get('retry-after'))).toBeGreaterThan(0)
    // another client is not affected
    const other = await t.call('POST', '/sign-up/email', {
      body: { email: 'u9@example.com', password: GOOD_PASSWORD },
      ip: '198.51.100.1',
    })
    expect(other.status).toBe(200)
  })

  it('shares one rate-limit bucket for every address in the same IPv6 /64', async () => {
    const t = setup()
    for (let i = 0; i < 20; i++) {
      await t.call('POST', '/sign-up/email', {
        body: { email: `u${i}@example.com`, password: GOOD_PASSWORD },
        ip: `2001:db8:1:2::${(i + 1).toString(16)}`,
      })
    }
    const limited = await t.call('POST', '/sign-up/email', {
      body: { email: 'x@example.com', password: GOOD_PASSWORD },
      ip: '2001:db8:1:2:ffff::9',
    })
    expect(limited.status).toBe(429)
  })

  it('runs the user.created hook without the password hash, and survives a failing hook and mailer', async () => {
    const seen: unknown[] = []
    const t = setup({
      hooks: {
        'user.created': async (e) => {
          seen.push(e)
          throw new Error('hook exploded')
        },
      },
      sendEmail: async () => {
        throw new Error('smtp down https://x.test/verify?token=SECRET123')
      },
    })
    const r = await t.call('POST', '/sign-up/email', { body: signUpBody })
    expect(r.status).toBe(200)
    expect(seen).toHaveLength(1)
    expect(JSON.stringify(seen)).not.toContain('passwordHash')
    expect(JSON.stringify(seen)).not.toContain('fake$')
    await vi.waitFor(() => expect(t.logs.some((l) => l.event === 'email.send_failed')).toBe(true))
    expect(t.logs.some((l) => l.event === 'hook.failed')).toBe(true)
    expect(JSON.stringify(t.logs)).not.toContain('SECRET123')
  })

  it('is closed when email/password is disabled', async () => {
    const t = setup({ emailPassword: { enabled: false } })
    expect((await t.call('POST', '/sign-up/email', { body: signUpBody })).status).toBe(404)
  })
})
