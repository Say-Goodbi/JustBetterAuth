import { describe, expect, it } from 'vitest'
import { setup } from './helpers'
import { setupOAuth } from './oauth-helpers'
import { codeFor, enableFor, GOOD_PASSWORD, signedIn } from './two-factor-helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

describe('enabling two-factor (review fixes)', () => {
  it('needs the password: a stolen session alone cannot lock the owner out', async () => {
    const t = setup()
    const { user, cookie } = await signedIn(t)
    for (const body of [undefined, {}, { password: 'wrong password!' }]) {
      const r = await t.call('POST', '/two-factor/enable', { ...(body ? { body } : {}), cookie })
      expect(r.json.error.code).toBe('INVALID_CREDENTIALS')
    }
    expect(await t.storage.twoFactor.get(user.id)).toBeNull()
    expect(
      (await t.call('POST', '/two-factor/enable', { body: { password: GOOD_PASSWORD }, cookie }))
        .status,
    ).toBe(200)
  })

  it('needs a verified email address, so nobody can enroll on an address they only registered', async () => {
    const t = setup({ emailPassword: { requireEmailVerification: false } })
    await t.call('POST', '/sign-up/email', { body: creds })
    const { response } = await t.call('POST', '/sign-in/email', { body: creds })
    const r = await t.call('POST', '/two-factor/enable', {
      body: { password: GOOD_PASSWORD },
      cookie: t.cookieOf(response),
    })
    expect(r.status).toBe(400)
    expect(r.json.error.details).toEqual({ reason: 'email_not_verified' })
  })

  it('a user without a password can still enroll (the session proves the provider sign-in)', async () => {
    const t = await setupOAuth()
    const signedInOauth = await t.signIn({ sub: 'g-1', email: 'ada@example.com', name: 'Ada' })
    const r = await t.call('POST', '/two-factor/enable', { cookie: signedInOauth.sessionCookie! })
    expect(r.status).toBe(200)
  })
})

describe('regenerating backup codes (review fixes)', () => {
  it('needs the password, so a stolen session cannot read a new set and kill the old one', async () => {
    const t = setup()
    const { user, cookie } = await signedIn(t)
    const enabled = await enableFor(t, cookie)
    const before = await t.storage.backupCodes.countRemaining(user.id)
    for (const body of [undefined, { password: 'wrong password!' }]) {
      const r = await t.call('POST', '/two-factor/backup-codes', {
        ...(body ? { body } : {}),
        cookie: enabled.cookie,
      })
      expect(r.json.error.code).toBe('INVALID_CREDENTIALS')
    }
    expect(await t.storage.backupCodes.countRemaining(user.id)).toBe(before)
    const ok = await t.call('POST', '/two-factor/backup-codes', {
      body: { password: GOOD_PASSWORD },
      cookie: enabled.cookie,
    })
    expect(ok.json.backupCodes).toHaveLength(10)
  })

  it('a user without a password proves ownership with a current code', async () => {
    const t = setup()
    const { user, cookie } = await signedIn(t)
    const enabled = await enableFor(t, cookie)
    await t.storage.users.update(user.id, { passwordHash: null })
    t.clock.advance(30_000)
    expect(
      (await t.call('POST', '/two-factor/backup-codes', { cookie: enabled.cookie })).json.error
        .code,
    ).toBe('MFA_INVALID_CODE')
    const ok = await t.call('POST', '/two-factor/backup-codes', {
      body: { code: await codeFor(t, enabled.secret) },
      cookie: enabled.cookie,
    })
    expect(ok.status).toBe(200)
  })
})

describe('a long-term cap on wrong second-factor answers (review fixes)', () => {
  it('after 50 failures in a day the account stops accepting answers, even right ones, and logs it', async () => {
    const t = setup()
    const { user, cookie } = await signedIn(t)
    const enabled = await enableFor(t, cookie)
    t.clock.advance(30_000)
    await t.call('POST', '/sign-out', { cookie: enabled.cookie })
    const challenge = (await t.call('POST', '/sign-in/email', { body: creds })).json
      .challenge as string

    const day = Math.floor(t.clock.now().getTime() / 86_400_000)
    await t.kv.set(`mfa-failures:${user.id}:${day}`, '50', 86_400_000)
    const blocked = await t.call('POST', '/two-factor/verify', {
      body: { challenge, code: await codeFor(t, enabled.secret) },
    })
    expect(blocked.status).toBe(429)
    expect(blocked.json.error.code).toBe('RATE_LIMITED')
    expect(blocked.response.headers.getSetCookie()).toEqual([])
  })

  it('wrong answers are counted per user per day', async () => {
    const t = setup()
    const { user, cookie } = await signedIn(t)
    const enabled = await enableFor(t, cookie)
    t.clock.advance(30_000)
    await t.call('POST', '/sign-out', { cookie: enabled.cookie })
    const challenge = (await t.call('POST', '/sign-in/email', { body: creds })).json
      .challenge as string
    for (let i = 0; i < 3; i++)
      await t.call('POST', '/two-factor/verify', { body: { challenge, code: '000000' } })
    const day = Math.floor(t.clock.now().getTime() / 86_400_000)
    expect(await t.kv.get(`mfa-failures:${user.id}:${day}`)).toBe('3')
  })
})

describe('the provider redirect to the second-factor page (review fixes)', () => {
  it('sends no Referer: the challenge id is in its address', async () => {
    const t = await setupOAuth({}, { twoFactor: { applyToOAuthSignIn: true } })
    const first = await t.signIn({ sub: 'g-1', email: 'ada@example.com', name: 'Ada' })
    const cookie = first.sessionCookie!
    const enabled = await t.call('POST', '/two-factor/enable', { cookie })
    await t.call('POST', '/two-factor/confirm', {
      body: { code: await codeFor(t, enabled.json.secret) },
      cookie,
    })
    const again = await t.signIn({ sub: 'g-1', email: 'ada@example.com', name: 'Ada' })
    expect(new URL(again.response.headers.get('location')!).pathname).toBe('/two-factor')
    expect(again.response.headers.get('referrer-policy')).toBe('no-referrer')
  })
})
