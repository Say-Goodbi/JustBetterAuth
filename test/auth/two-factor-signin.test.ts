import { describe, expect, it } from 'vitest'
import { setup } from './helpers'
import { codeFor, enableFor, GOOD_PASSWORD, signedIn, type Tester } from './two-factor-helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

/** A user with two-factor enabled, signed out, with a fresh challenge from the password step. */
async function withChallenge(options: Parameters<typeof setup>[0] = {}) {
  const t = setup(options)
  const { user, cookie } = await signedIn(t)
  const enabled = await enableFor(t, cookie)
  t.clock.advance(30_000) // the confirming code's step is spent; the next one is fresh
  await t.call('POST', '/sign-out', { cookie: enabled.cookie })
  const challenge = await newChallenge(t)
  return { t, user, secret: enabled.secret, backupCodes: enabled.backupCodes, challenge }
}

async function newChallenge(t: Tester, ip = '203.0.113.7') {
  const r = await t.call('POST', '/sign-in/email', { body: creds, ip })
  return r.json.challenge as string
}

const verify = (
  t: Tester,
  body: Record<string, unknown>,
  options: { cookie?: string; ip?: string } = {},
) => t.call('POST', '/two-factor/verify', { body, ...options })

describe('sign-in with two-factor enabled', () => {
  it('gives a challenge and no session after the right password', async () => {
    const { t, user } = await withChallenge()
    const r = await t.call('POST', '/sign-in/email', { body: creds })
    expect(r.json.twoFactorRequired).toBe(true)
    expect(r.response.headers.getSetCookie()).toEqual([])
    expect(await t.storage.sessions.listByUser(user.id)).toEqual([])
  })

  it('does not reveal anything for a wrong password or an unverified address', async () => {
    const { t } = await withChallenge()
    const wrong = await t.call('POST', '/sign-in/email', {
      body: { ...creds, password: 'wrong password!' },
      ip: '198.51.100.9',
    })
    expect(wrong.json.error.code).toBe('INVALID_CREDENTIALS')
    expect(wrong.json.challenge).toBeUndefined()
  })

  it('never runs the session.created hook for the password step', async () => {
    const events: string[] = []
    const { t } = await withChallenge({
      hooks: { 'session.created': (e) => void events.push(e.method) },
    })
    await t.call('POST', '/sign-in/email', { body: creds })
    expect(events).toEqual(['password']) // only the sign-in that enabled it; the challenge issued none
  })
})

describe('POST /two-factor/verify', () => {
  it('signs in with a TOTP code: cookie, public user, amr pwd+totp, session.created with method mfa', async () => {
    const methods: string[] = []
    const { t, user, secret, challenge } = await withChallenge({
      hooks: { 'session.created': (e) => void methods.push(e.method) },
    })
    const r = await verify(t, { challenge, code: await codeFor(t, secret) })
    expect(r.status).toBe(200)
    expect(r.json.user.id).toBe(user.id)
    expect(JSON.stringify(r.json)).not.toContain('passwordHash')
    const cookie = t.cookieOf(r.response)
    const me = await t.call('GET', '/session', { cookie })
    expect(me.json.session.amr).toEqual(['pwd', 'totp'])
    expect(me.json.session.mfaVerified).toBe(true)
    expect(methods.at(-1)).toBe('mfa')
  })

  it('accepts a code with spaces and the next step (clock drift), and refuses wrong and malformed ones', async () => {
    const { t, secret, challenge } = await withChallenge()
    for (const code of ['000000', '12345', 'abcdef', '']) {
      expect((await verify(t, { challenge, code })).json.error.code, code).toBe('MFA_INVALID_CODE')
    }
    const code = await codeFor(t, secret, 1)
    expect(
      (await verify(t, { challenge, code: `${code.slice(0, 3)} ${code.slice(3)}` })).status,
    ).toBe(200)
  })

  it('wrong codes sent all at once get no more than five checks on one challenge', async () => {
    const { t, challenge } = await withChallenge()
    const answers = await Promise.all(
      Array.from({ length: 10 }, () => verify(t, { challenge, code: '000000' })),
    )
    const checked = answers.filter((r) => r.json.error.details?.reason !== 'challenge')
    expect(checked).toHaveLength(5)
    expect(answers.every((r) => r.json.error.code === 'MFA_INVALID_CODE')).toBe(true)
  })

  it('the code that confirmed the enrollment cannot be used to sign in (replay)', async () => {
    const t = setup()
    const { cookie } = await signedIn(t)
    const enabled = await enableFor(t, cookie)
    await t.call('POST', '/sign-out', { cookie: enabled.cookie })
    const challenge = await newChallenge(t)
    const sameStep = await verify(t, { challenge, code: await codeFor(t, enabled.secret) })
    expect(sameStep.json.error.code).toBe('MFA_INVALID_CODE')
    t.clock.advance(30_000)
    expect((await verify(t, { challenge, code: await codeFor(t, enabled.secret) })).status).toBe(
      200,
    )
  })

  it('a code works once: a second sign-in in the same step with the same code is refused', async () => {
    const { t, secret, challenge } = await withChallenge()
    const code = await codeFor(t, secret)
    expect((await verify(t, { challenge, code })).status).toBe(200)
    const second = await newChallenge(t, '198.51.100.5')
    expect((await verify(t, { challenge: second, code })).json.error.code).toBe('MFA_INVALID_CODE')
  })

  it('the challenge is single use', async () => {
    const { t, secret, challenge } = await withChallenge()
    expect((await verify(t, { challenge, code: await codeFor(t, secret) })).status).toBe(200)
    t.clock.advance(30_000)
    const again = await verify(t, { challenge, code: await codeFor(t, secret) })
    expect(again.json.error.details).toEqual({ reason: 'challenge' })
  })

  it('one of two simultaneous answers to a challenge gets the session', async () => {
    const { t, user, secret, challenge } = await withChallenge()
    const code = await codeFor(t, secret)
    const results = await Promise.all([
      verify(t, { challenge, code }, { ip: '198.51.100.1' }),
      verify(t, { challenge, code }, { ip: '198.51.100.2' }),
    ])
    expect(results.filter((r) => r.status === 200)).toHaveLength(1)
    expect(await t.storage.sessions.listByUser(user.id)).toHaveLength(1)
  })

  it('kills the challenge on the fifth wrong answer: even the right code fails afterwards (S22)', async () => {
    const { t, secret, challenge } = await withChallenge()
    for (let i = 0; i < 5; i++)
      expect((await verify(t, { challenge, code: '000000' })).json.error.code).toBe(
        'MFA_INVALID_CODE',
      )
    const late = await verify(t, { challenge, code: await codeFor(t, secret) })
    expect(late.status).toBe(401)
    expect(late.json.error.details).toEqual({ reason: 'challenge' })
  })

  it('four wrong answers leave the challenge usable', async () => {
    const { t, secret, challenge } = await withChallenge()
    for (let i = 0; i < 4; i++) await verify(t, { challenge, code: '000000' })
    expect((await verify(t, { challenge, code: await codeFor(t, secret) })).status).toBe(200)
  })

  it('refuses an expired challenge, an unknown one and garbage', async () => {
    const { t, secret, challenge } = await withChallenge()
    t.clock.advance(5 * 60 * 1000 + 1000)
    expect(
      (await verify(t, { challenge, code: await codeFor(t, secret) })).json.error.details,
    ).toEqual({ reason: 'challenge' })
    for (const bad of ['', 'x', 'a'.repeat(43), '../../etc/passwd', 'x'.repeat(300)]) {
      expect((await verify(t, { challenge: bad, code: '123456' })).status, bad).toBe(
        bad.length > 256 ? 400 : 401,
      )
    }
  })

  it('wants exactly one of code and backupCode', async () => {
    const { t, challenge } = await withChallenge()
    for (const body of [
      { challenge },
      { challenge, code: '123456', backupCode: 'AAAA' },
      { code: '123456' },
      { challenge, code: 5 },
    ]) {
      expect((await verify(t, body as never)).json.error.code, JSON.stringify(body)).toBe(
        'VALIDATION_ERROR',
      )
    }
  })

  it('a backup code signs in once, in any spelling, with amr pwd+backup (S23)', async () => {
    const { t, user, backupCodes, challenge } = await withChallenge()
    const code = backupCodes[0]!
    const r = await verify(t, { challenge, backupCode: code.toLowerCase().replaceAll('-', ' ') })
    expect(r.status).toBe(200)
    expect(
      (await t.call('GET', '/session', { cookie: t.cookieOf(r.response) })).json.session.amr,
    ).toEqual(['pwd', 'backup'])
    expect(await t.storage.backupCodes.countRemaining(user.id)).toBe(9)
    const second = await newChallenge(t, '198.51.100.5')
    expect((await verify(t, { challenge: second, backupCode: code })).json.error.code).toBe(
      'MFA_INVALID_CODE',
    )
  })

  it('a backup code used twice at once has one winner', async () => {
    const { t, backupCodes } = await withChallenge()
    const a = await newChallenge(t, '198.51.100.1')
    const b = await newChallenge(t, '198.51.100.2')
    const results = await Promise.all([
      verify(t, { challenge: a, backupCode: backupCodes[1] }, { ip: '198.51.100.1' }),
      verify(t, { challenge: b, backupCode: backupCodes[1] }, { ip: '198.51.100.2' }),
    ])
    expect(results.filter((r) => r.status === 200)).toHaveLength(1)
  })

  it('fails closed when the user has the flag but no confirmed enrollment', async () => {
    const t = setup()
    const { user, cookie } = await signedIn(t)
    await t.storage.users.update(user.id, { twoFactorEnabled: true })
    await t.call('POST', '/sign-out', { cookie })
    const challenge = await newChallenge(t)
    const r = await verify(t, { challenge, code: '123456' })
    expect(r.json.error.code).toBe('MFA_INVALID_CODE')
    expect(r.response.headers.getSetCookie()).toEqual([])
  })

  it('replaces a session the browser already holds', async () => {
    const { t, user, secret, challenge } = await withChallenge()
    const other = await t.signUpVerified('grace@example.com')
    const { response } = await t.call('POST', '/sign-in/email', {
      body: { email: 'grace@example.com', password: GOOD_PASSWORD },
      ip: '198.51.100.40',
    })
    const held = t.cookieOf(response)
    const r = await verify(t, { challenge, code: await codeFor(t, secret) }, { cookie: held })
    expect(r.status).toBe(200)
    expect((await t.call('GET', '/session', { cookie: held })).json).toBeNull()
    expect(await t.storage.sessions.listByUser(other.id)).toEqual([])
    expect(await t.storage.sessions.listByUser(user.id)).toHaveLength(1)
  })

  it('limits attempts per client address and requires a same-origin request', async () => {
    const { t, challenge } = await withChallenge()
    expect((await verify(t, { challenge, code: '000000' }, { ip: '198.51.100.99' })).status).toBe(
      401,
    )
    const foreign = await t.call('POST', '/two-factor/verify', {
      body: { challenge, code: '123456' },
      headers: { origin: 'https://evil.example' },
    })
    expect(foreign.status).toBe(403)
    const other = setup()
    for (let i = 0; i < 20; i++) await verify(other, { challenge: 'a'.repeat(43), code: '123456' })
    expect((await verify(other, { challenge: 'a'.repeat(43), code: '123456' })).status).toBe(429)
  })

  it('keeps the secret and the codes out of the logs', async () => {
    const { t, secret, backupCodes, challenge } = await withChallenge()
    await verify(t, { challenge, code: await codeFor(t, secret) })
    await verify(t, { challenge: 'a'.repeat(43), code: '654321' })
    const logged = JSON.stringify(t.logs)
    for (const sensitive of [secret, backupCodes[0]!, challenge])
      expect(logged).not.toContain(sensitive)
  })
})
