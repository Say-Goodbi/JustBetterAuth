import { describe, expect, it, vi } from 'vitest'
import { bytesToHex } from '../../src/crypto/encoding'
import { sha1 } from '../../src/crypto/hash'
import { GOOD_PASSWORD, setup } from './helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }
const NEW_PASSWORD = 'a brand new passphrase'

async function requested(overrides: Parameters<typeof setup>[0] = {}) {
  const t = setup(overrides)
  const user = await t.signUpVerified()
  t.mails.length = 0
  await t.call('POST', '/password/forgot', { body: { email: creds.email } })
  await t.mailed()
  const token = new URL(t.mails[0]!.url!).searchParams.get('token')!
  return { t, user, token }
}

describe('POST /password/forgot', () => {
  it('emails a reset link on the reset page, valid for an hour', async () => {
    const { t, token } = await requested()
    const mail = t.mails[0]!
    expect(mail).toMatchObject({ type: 'reset_password', to: 'ada@example.com' })
    expect(new URL(mail.url!).pathname).toBe('/reset-password')
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(mail.expiresAt!.getTime()).toBe(t.clock.now().getTime() + 3600 * 1000)
  })

  it('answers the same, and sends nothing, for an unknown address', async () => {
    const t = setup()
    await t.signUpVerified()
    await t.mailed()
    t.mails.length = 0
    const known = await t.call('POST', '/password/forgot', { body: { email: creds.email } })
    const unknown = await t.call('POST', '/password/forgot', {
      body: { email: 'nobody@example.com' },
    })
    expect(unknown.status).toBe(known.status)
    expect(unknown.json).toEqual(known.json)
    await t.mailed()
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(t.mails.map((m) => m.to)).toEqual(['ada@example.com'])
  })

  it('answers a known address before writing its link, so timing does not tell it apart', async () => {
    const t = setup()
    await t.signUpVerified()
    await t.mailed()
    t.mails.length = 0
    const create = t.storage.verifications.create
    let release!: () => void
    const gate = new Promise<void>((resolve) => (release = resolve))
    t.storage.verifications.create = async (row) => {
      await gate
      return create(row)
    }
    const r = await t.call('POST', '/password/forgot', { body: { email: creds.email } })
    expect(r.json).toEqual({ status: 'reset_sent' })
    expect(t.mails).toEqual([]) // the link is still being written
    release()
    await t.mailed()
    expect(t.mails[0]!.type).toBe('reset_password')
  })

  it('still answers when the link cannot be written, and logs it without the token', async () => {
    const t = setup()
    await t.signUpVerified()
    t.storage.verifications.create = async () => {
      throw new Error('database down')
    }
    const r = await t.call('POST', '/password/forgot', { body: { email: creds.email } })
    expect(r.json).toEqual({ status: 'reset_sent' })
    await vi.waitFor(() =>
      expect(t.logs.some((l) => l.event === 'email.link_failed')).toBe(true),
    )
  })

  it('a new link invalidates the previous one', async () => {
    const { t, token: first } = await requested()
    await t.call('POST', '/password/forgot', { body: { email: creds.email } })
    await t.mailed(2)
    expect(
      (
        await t.call('POST', '/password/reset', {
          body: { token: first, newPassword: NEW_PASSWORD },
        })
      ).status,
    ).toBe(400)
  })

  it('limits requests per address (3 an hour) and per client address', async () => {
    const t = setup()
    for (let i = 0; i < 3; i++) {
      await t.call('POST', '/password/forgot', {
        body: { email: creds.email },
        ip: `198.51.100.${i + 1}`,
      })
    }
    expect(
      (
        await t.call('POST', '/password/forgot', {
          body: { email: creds.email },
          ip: '198.51.100.99',
        })
      ).status,
    ).toBe(429)
    const u = setup()
    for (let i = 0; i < 10; i++)
      await u.call('POST', '/password/forgot', { body: { email: `u${i}@example.com` } })
    expect(
      (await u.call('POST', '/password/forgot', { body: { email: 'u11@example.com' } })).status,
    ).toBe(429)
  })

  it('also lets a user who has no password (signed up with a provider) set one', async () => {
    const t = setup()
    const user = await t.signUpVerified()
    await t.storage.users.update(user.id, { passwordHash: null })
    t.mails.length = 0
    await t.call('POST', '/password/forgot', { body: { email: creds.email } })
    await t.mailed()
    expect(t.mails[0]!.type).toBe('reset_password')
  })
})

describe('POST /password/reset', () => {
  it('sets the password, ends every session, and the old password stops working', async () => {
    const { t, user, token } = await requested()
    const signedIn = await t.call('POST', '/sign-in/email', { body: creds })
    const cookie = t.cookieOf(signedIn.response)
    t.mails.length = 0

    const reset = await t.call('POST', '/password/reset', {
      body: { token, newPassword: NEW_PASSWORD },
    })
    expect(reset.json).toEqual({ status: 'password_reset' })
    expect(reset.response.headers.getSetCookie()).toEqual([]) // never signs anyone in
    expect((await t.call('GET', '/session', { cookie })).json).toBeNull()
    expect(await t.storage.sessions.listByUser(user.id)).toEqual([])
    expect(
      (await t.call('POST', '/sign-in/email', { body: creds, ip: '198.51.100.9' })).status,
    ).toBe(401)
    expect(
      (
        await t.call('POST', '/sign-in/email', {
          body: { ...creds, password: NEW_PASSWORD },
          ip: '198.51.100.8',
        })
      ).status,
    ).toBe(200)

    await t.mailed()
    expect(t.mails[0]).toMatchObject({ type: 'password_changed', to: 'ada@example.com' })
    expect(t.mails[0]!.url).toBeUndefined()
  })

  it('is single use, also under concurrency, and expires', async () => {
    const { t, token } = await requested()
    const results = await Promise.all([
      t.call('POST', '/password/reset', { body: { token, newPassword: NEW_PASSWORD } }),
      t.call('POST', '/password/reset', { body: { token, newPassword: 'another new passphrase' } }),
    ])
    expect(results.map((r) => r.status).sort()).toEqual([200, 400])
    expect(results.find((r) => r.status === 400)!.json.error.code).toBe('TOKEN_INVALID')

    const late = await requested()
    late.t.clock.advance(3600 * 1000 + 1000)
    const expired = await late.t.call('POST', '/password/reset', {
      body: { token: late.token, newPassword: NEW_PASSWORD },
    })
    expect(expired.json.error.code).toBe('TOKEN_INVALID')
  })

  it('keeps the link usable after a weak or breached password is refused', async () => {
    const hex = bytesToHex(await sha1(NEW_PASSWORD)).toUpperCase()
    const hibp = vi.fn(async (_url: string) => new Response(`${hex.slice(5)}:9`))
    const { t, token } = await requested({
      fetch: hibp as never,
      emailPassword: { breachedPasswordCheck: 'hibp' },
    })
    const weak = await t.call('POST', '/password/reset', { body: { token, newPassword: 'short' } })
    expect(weak.json.error.code).toBe('WEAK_PASSWORD')
    const breached = await t.call('POST', '/password/reset', {
      body: { token, newPassword: NEW_PASSWORD },
    })
    expect(breached.json.error.code).toBe('BREACHED_PASSWORD')
    const ok = await t.call('POST', '/password/reset', {
      body: { token, newPassword: 'a passphrase nobody has used' },
    })
    expect(ok.status).toBe(200)
  })

  it('proves the mailbox: an unverified address becomes verified', async () => {
    const t = setup()
    await t.call('POST', '/sign-up/email', { body: creds })
    t.mails.length = 0
    await t.call('POST', '/password/forgot', { body: { email: creds.email } })
    await t.mailed()
    const token = new URL(t.mails[0]!.url!).searchParams.get('token')!
    await t.call('POST', '/password/reset', { body: { token, newPassword: NEW_PASSWORD } })
    expect((await t.storage.users.byEmail(creds.email))!.emailVerifiedAt).not.toBeNull()
    expect(
      (await t.call('POST', '/sign-in/email', { body: { ...creds, password: NEW_PASSWORD } }))
        .status,
    ).toBe(200)
  })

  it('does not accept an email verification link, and a reset link does not verify email', async () => {
    const t = setup()
    await t.call('POST', '/sign-up/email', { body: creds })
    await t.mailed()
    const verifyToken = new URL(t.mails[0]!.url!).searchParams.get('token')!
    expect(
      (
        await t.call('POST', '/password/reset', {
          body: { token: verifyToken, newPassword: NEW_PASSWORD },
        })
      ).status,
    ).toBe(400)
    const { t: u, token } = await requested()
    expect((await u.call('POST', '/email/verify', { body: { token } })).status).toBe(400)
  })

  it('does not bypass a second factor: no session is issued', async () => {
    const { t, user, token } = await requested()
    await t.storage.users.update(user.id, { twoFactorEnabled: true })
    await t.call('POST', '/password/reset', { body: { token, newPassword: NEW_PASSWORD } })
    const r = await t.call('POST', '/sign-in/email', { body: { ...creds, password: NEW_PASSWORD } })
    expect(r.json).toMatchObject({ twoFactorRequired: true })
    expect(r.response.headers.getSetCookie()).toEqual([])
  })

  it('runs the password.changed hook without secrets, and survives a failing one', async () => {
    const seen: unknown[] = []
    const { t, token } = await requested({
      hooks: {
        'password.changed': async (e) => {
          seen.push(e)
          throw new Error('boom')
        },
      },
    })
    const r = await t.call('POST', '/password/reset', {
      body: { token, newPassword: NEW_PASSWORD },
    })
    expect(r.status).toBe(200)
    expect(seen).toEqual([{ userId: expect.any(String) }])
  })

  it('limits attempts per client address', async () => {
    const t = setup()
    for (let i = 0; i < 20; i++)
      await t.call('POST', '/password/reset', {
        body: { token: 'guess', newPassword: NEW_PASSWORD },
      })
    expect(
      (
        await t.call('POST', '/password/reset', {
          body: { token: 'guess', newPassword: NEW_PASSWORD },
        })
      ).status,
    ).toBe(429)
  })

  it('is closed when email/password is disabled', async () => {
    const t = setup({ emailPassword: { enabled: false } })
    expect(
      (await t.call('POST', '/password/forgot', { body: { email: creds.email } })).status,
    ).toBe(404)
  })
})
