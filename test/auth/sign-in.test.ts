import { describe, expect, it } from 'vitest'
import { GOOD_PASSWORD, setup } from './helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

describe('POST /sign-in/email', () => {
  it('signs in a verified user: HttpOnly cookie, public user only, working session', async () => {
    const t = setup()
    await t.signUpVerified()
    const { status, json, response } = await t.call('POST', '/sign-in/email', {
      body: { ...creds, email: ' ADA@example.com ' },
    })
    expect(status).toBe(200)
    expect(json.user).toMatchObject({ email: 'ada@example.com', emailVerified: true })
    expect(JSON.stringify(json)).not.toContain('passwordHash')
    expect(JSON.stringify(json)).not.toContain('fake$')

    const header = response.headers.getSetCookie()
    expect(header).toHaveLength(1)
    expect(header[0]).toMatch(
      /^jba_session=[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; SameSite=Lax; Max-Age=2592000$/,
    )
    expect(header[0]).not.toContain('Secure')

    const session = await t.call('GET', '/session', { cookie: t.cookieOf(response) })
    expect(session.json.user.email).toBe('ada@example.com')
    expect(session.json.session).not.toHaveProperty('tokenHash')
    expect(session.json.session.amr).toEqual(['pwd'])
  })

  it('stores the client address and user agent for the session list', async () => {
    const t = setup()
    const user = await t.signUpVerified()
    await t.call('POST', '/sign-in/email', {
      body: creds,
      ip: '2001:DB8::5',
      headers: { 'user-agent': 'Agent\t/1.0' },
    })
    const [session] = await t.storage.sessions.listByUser(user.id)
    expect(session).toMatchObject({ ip: '2001:db8::5', userAgent: 'Agent/1.0' })
  })

  it('does not store an address that is not an IP (a port, "unknown")', async () => {
    const t = setup()
    const user = await t.signUpVerified()
    await t.call('POST', '/sign-in/email', { body: creds, ip: '203.0.113.7:5555' })
    await t.call('POST', '/sign-in/email', { body: creds, ip: 'unknown' })
    expect((await t.storage.sessions.listByUser(user.id)).map((s) => s.ip)).toEqual([null, null])
  })

  it('gives the same answer for a wrong password and an unknown address, with the same work', async () => {
    const t = setup()
    await t.signUpVerified()
    const wrong = await t.call('POST', '/sign-in/email', {
      body: { ...creds, password: 'wrong password!' },
    })
    const before = t.calls.verify
    const unknown = await t.call('POST', '/sign-in/email', {
      body: { email: 'nobody@example.com', password: 'wrong password!' },
    })
    expect(t.calls.verify).toBe(before + 1) // the unknown address is verified against a dummy hash
    expect(unknown.status).toBe(401)
    expect(unknown.json).toEqual(wrong.json)
    expect(wrong.json.error.code).toBe('INVALID_CREDENTIALS')
    expect(wrong.response.headers.getSetCookie()).toEqual([])
  })

  it('treats an unparsable address like an unknown one', async () => {
    const t = setup()
    const r = await t.call('POST', '/sign-in/email', {
      body: { email: 'nope', password: 'whatever-it-is' },
    })
    expect(r.json.error.code).toBe('INVALID_CREDENTIALS')
    expect(t.calls.verify).toBeGreaterThan(0)
  })

  it('refuses a huge password before hashing', async () => {
    const t = setup()
    await t.signUpVerified()
    const before = t.calls.verify
    const r = await t.call('POST', '/sign-in/email', {
      body: { ...creds, password: 'x'.repeat(500) },
    })
    expect(r.json.error.code).toBe('INVALID_CREDENTIALS')
    expect(t.calls.verify).toBe(before)
  })

  it('works after the emailed link is used, and not before', async () => {
    const t = setup()
    await t.call('POST', '/sign-up/email', { body: creds })
    await t.mailed()
    expect((await t.call('POST', '/sign-in/email', { body: creds })).status).toBe(403)
    const token = new URL(t.mails[0]!.url!).searchParams.get('token')!
    await t.call('POST', '/email/verify', { body: { token } })
    expect((await t.call('POST', '/sign-in/email', { body: creds })).status).toBe(200)
  })

  it('requires a verified email by default, and not when configured otherwise', async () => {
    const t = setup()
    await t.call('POST', '/sign-up/email', { body: creds })
    const refused = await t.call('POST', '/sign-in/email', { body: creds })
    expect(refused.status).toBe(403)
    expect(refused.json.error.code).toBe('EMAIL_NOT_VERIFIED')
    expect(refused.response.headers.getSetCookie()).toEqual([])

    const open = setup({ emailPassword: { requireEmailVerification: false } })
    await open.call('POST', '/sign-up/email', { body: creds })
    expect((await open.call('POST', '/sign-in/email', { body: creds })).status).toBe(200)
  })

  it('never issues a session from a password alone to a user who has two-factor enabled', async () => {
    const t = setup()
    const user = await t.signUpVerified()
    await t.storage.users.update(user.id, { twoFactorEnabled: true })
    const r = await t.call('POST', '/sign-in/email', { body: creds })
    expect(r.status).toBe(200)
    expect(r.json).toEqual({
      twoFactorRequired: true,
      challenge: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
    })
    expect(r.json.user).toBeUndefined()
    expect(r.response.headers.getSetCookie()).toEqual([])
    expect(await t.storage.sessions.listByUser(user.id)).toEqual([])
  })

  it('limits wrong passwords per account and address without locking the owner out', async () => {
    const t = setup()
    await t.signUpVerified()
    const bad = { ...creds, password: 'wrong password!' }
    const attacker = '203.0.113.7'
    for (let i = 0; i < 5; i++)
      expect((await t.call('POST', '/sign-in/email', { body: bad, ip: attacker })).status).toBe(401)
    // The attacker's address is done with this account, even with the right password...
    expect((await t.call('POST', '/sign-in/email', { body: creds, ip: attacker })).status).toBe(429)
    // ...but the owner, from their own address, still signs in.
    expect((await t.call('POST', '/sign-in/email', { body: creds, ip: '198.51.100.1' })).status).toBe(
      200,
    )
  })

  it('does not count successful sign-ins against the account', async () => {
    const t = setup()
    await t.signUpVerified()
    for (let i = 0; i < 8; i++)
      expect((await t.call('POST', '/sign-in/email', { body: creds })).status).toBe(200)
  })

  it('caps wrong passwords per account across all addresses', async () => {
    const t = setup()
    await t.signUpVerified()
    const bad = { ...creds, password: 'wrong password!' }
    for (let i = 0; i < 30; i++)
      expect(
        (await t.call('POST', '/sign-in/email', { body: bad, ip: `198.51.100.${i}` })).status,
      ).toBe(401)
    const next = await t.call('POST', '/sign-in/email', { body: creds, ip: '198.51.100.99' })
    expect(next.status).toBe(429)
  })

  it('limits attempts per client address', async () => {
    const u = setup()
    // 30 per 15 min: people behind one NAT address can still sign in
    for (let i = 0; i < 30; i++) {
      const r = await u.call('POST', '/sign-in/email', {
        body: { email: `x${i}@example.com`, password: 'wrong password!' },
      })
      expect(r.status).toBe(401)
    }
    const byIp = await u.call('POST', '/sign-in/email', {
      body: { email: 'x99@example.com', password: 'wrong password!' },
    })
    expect(byIp.status).toBe(429)
  })

  it('counts equivalent spellings of an address as the same account', async () => {
    const t = setup()
    const spellings = [
      'ADA@example.com',
      ' ada@example.com',
      'ada@EXAMPLE.com',
      'Ada@example.com',
      'aDa@example.com',
    ]
    for (const email of spellings) {
      await t.call('POST', '/sign-in/email', { body: { email, password: 'wrong password!' } })
    }
    const r = await t.call('POST', '/sign-in/email', {
      body: { email: 'ada@example.com', password: 'wrong password!' },
    })
    expect(r.status).toBe(429)
  })

  it('replaces a session the browser already holds (no fixation)', async () => {
    const t = setup()
    const user = await t.signUpVerified()
    const first = await t.call('POST', '/sign-in/email', { body: creds })
    const second = await t.call('POST', '/sign-in/email', {
      body: creds,
      cookie: t.cookieOf(first.response),
    })
    expect(t.cookieOf(second.response)).not.toBe(t.cookieOf(first.response))
    expect(
      (await t.call('GET', '/session', { cookie: t.cookieOf(first.response) })).json,
    ).toBeNull()
    expect(
      (await t.call('GET', '/session', { cookie: t.cookieOf(second.response) })).json,
    ).not.toBeNull()
    expect(await t.storage.sessions.listByUser(user.id)).toHaveLength(1)
  })

  it('upgrades a hash made with weaker parameters after a successful sign-in only', async () => {
    const t = setup()
    const user = await t.signUpVerified()
    await t.storage.users.update(user.id, { passwordHash: `old$${GOOD_PASSWORD}` })
    await t.call('POST', '/sign-in/email', { body: { ...creds, password: 'wrong password!' } })
    expect((await t.storage.users.byId(user.id))!.passwordHash).toBe(`old$${GOOD_PASSWORD}`)
    await t.call('POST', '/sign-in/email', { body: creds })
    expect((await t.storage.users.byId(user.id))!.passwordHash).toBe(`fake$${GOOD_PASSWORD}`)
  })

  it('runs session hooks and tolerates one that throws', async () => {
    const events: string[] = []
    const t = setup({
      hooks: {
        'session.created': async (e) => {
          events.push(`created:${e.method}:${Object.keys(e.session).includes('tokenHash')}`)
          throw new Error('boom')
        },
        'session.revoked': async (e) => {
          events.push(`revoked:${e.reason}`)
        },
      },
    })
    await t.signUpVerified()
    const r = await t.call('POST', '/sign-in/email', { body: creds })
    expect(r.status).toBe(200)
    await t.call('POST', '/sign-out', { cookie: t.cookieOf(r.response) })
    expect(events).toEqual(['created:password:false', 'revoked:sign_out'])
  })

  it('uses a __Host- Secure cookie on https', async () => {
    const t = setup({ baseUrl: 'https://app.example.com' })
    await t.signUpVerified()
    const r = await t.call('POST', '/sign-in/email', { body: creds })
    expect(r.response.headers.getSetCookie()[0]).toMatch(/^__Host-jba_session=.*; Secure$/)
  })
})
