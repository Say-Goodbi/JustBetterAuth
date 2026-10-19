import { describe, expect, it } from 'vitest'
import { makeTwoFactor, uniqueHash } from '../../src/testing'
import { setup } from './helpers'
import { codeFor, enableFor, GOOD_PASSWORD, signedIn, type Tester } from './two-factor-helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

async function withTwoFactor(options: Parameters<typeof setup>[0] = {}) {
  const t = setup(options)
  const { user, cookie } = await signedIn(t)
  const enabled = await enableFor(t, cookie)
  return { t, user, ...enabled }
}

const disable = (t: Tester, body: Record<string, unknown>, cookie: string) =>
  t.call('POST', '/two-factor/disable', { body, cookie })

describe('POST /two-factor/disable', () => {
  it('turns two-factor off with the password: rows gone, new session token, plain sign-in again', async () => {
    const events: unknown[] = []
    const { t, user, cookie } = await withTwoFactor({
      hooks: { 'twoFactor.disabled': (e) => void events.push(e) },
    })
    const r = await disable(t, { password: GOOD_PASSWORD }, cookie)
    expect(r.json).toEqual({ status: 'disabled' })
    expect(await t.storage.twoFactor.get(user.id)).toBeNull()
    expect(await t.storage.backupCodes.countRemaining(user.id)).toBe(0)
    expect((await t.storage.users.byId(user.id))!.twoFactorEnabled).toBe(false)
    expect(t.cookieOf(r.response)).not.toBe(cookie)
    expect((await t.call('GET', '/session', { cookie })).json).toBeNull()
    expect(events).toEqual([{ userId: user.id }])
    const again = await t.call('POST', '/sign-in/email', { body: creds, ip: '198.51.100.8' })
    expect(again.json.user.id).toBe(user.id)
  })

  it('a wrong or missing password changes nothing, and a code is no substitute for a password', async () => {
    const { t, user, secret, cookie } = await withTwoFactor()
    t.clock.advance(30_000)
    for (const body of [{ password: 'wrong password!' }, {}, { code: await codeFor(t, secret) }]) {
      const r = await disable(t, body, cookie)
      expect(r.json.error.code, JSON.stringify(body)).toBe('INVALID_CREDENTIALS')
    }
    expect((await t.storage.users.byId(user.id))!.twoFactorEnabled).toBe(true)
  })

  it('limits guesses per user', async () => {
    const { t, cookie } = await withTwoFactor()
    for (let i = 0; i < 5; i++) await disable(t, { password: 'wrong password!' }, cookie)
    expect((await disable(t, { password: GOOD_PASSWORD }, cookie)).status).toBe(429)
  })

  it('needs a recent sign-in and a user who has two-factor', async () => {
    const { t, cookie } = await withTwoFactor()
    t.clock.advance(11 * 60 * 1000)
    expect((await disable(t, { password: GOOD_PASSWORD }, cookie)).json.error.code).toBe(
      'REAUTH_REQUIRED',
    )

    const plain = setup()
    const { cookie: plainCookie } = await signedIn(plain)
    const r = await disable(plain, { password: GOOD_PASSWORD }, plainCookie)
    expect(r.json.error.details).toEqual({ reason: 'not_enabled' })
  })

  describe('a user who has no password (signed up through a provider)', () => {
    async function passwordless() {
      const ctx = await withTwoFactor()
      await ctx.t.storage.users.update(ctx.user.id, { passwordHash: null })
      ctx.t.clock.advance(30_000)
      return ctx
    }

    it('proves ownership with a current TOTP code', async () => {
      const { t, user, secret, cookie } = await passwordless()
      expect((await disable(t, { code: '000000' }, cookie)).json.error.code).toBe(
        'MFA_INVALID_CODE',
      )
      expect((await disable(t, {}, cookie)).json.error.code).toBe('MFA_INVALID_CODE')
      expect((await disable(t, { code: await codeFor(t, secret) }, cookie)).status).toBe(200)
      expect((await t.storage.users.byId(user.id))!.twoFactorEnabled).toBe(false)
    })

    it('or with a backup code, once', async () => {
      const { t, user, backupCodes, cookie } = await passwordless()
      expect((await disable(t, { backupCode: backupCodes[0] }, cookie)).status).toBe(200)
      expect(await t.storage.twoFactor.get(user.id)).toBeNull()
    })
  })
})

describe('POST /two-factor/backup-codes', () => {
  it('replaces the whole set: ten new codes work, every old one is dead', async () => {
    const { t, user, backupCodes, cookie } = await withTwoFactor()
    const used = await t.storage.backupCodes.countRemaining(user.id)
    expect(used).toBe(10)
    const r = await t.call('POST', '/two-factor/backup-codes', {
      body: { password: GOOD_PASSWORD },
      cookie,
    })
    expect(r.status).toBe(200)
    expect(r.json.backupCodes).toHaveLength(10)
    expect(new Set([...backupCodes, ...r.json.backupCodes]).size).toBe(20)
    expect(await t.storage.backupCodes.countRemaining(user.id)).toBe(10)

    await t.call('POST', '/sign-out', { cookie })
    const old = await t.call('POST', '/sign-in/email', { body: creds, ip: '198.51.100.3' })
    expect(
      (
        await t.call('POST', '/two-factor/verify', {
          body: { challenge: old.json.challenge, backupCode: backupCodes[0] },
        })
      ).json.error.code,
    ).toBe('MFA_INVALID_CODE')
    expect(
      (
        await t.call('POST', '/two-factor/verify', {
          body: { challenge: old.json.challenge, backupCode: r.json.backupCodes[0] },
        })
      ).status,
    ).toBe(200)
  })

  it('needs a recent sign-in and two-factor, and is limited', async () => {
    const { t, cookie } = await withTwoFactor()
    for (let i = 0; i < 5; i++)
      await t.call('POST', '/two-factor/backup-codes', {
        body: { password: GOOD_PASSWORD },
        cookie,
      })
    expect(
      (
        await t.call('POST', '/two-factor/backup-codes', {
          body: { password: GOOD_PASSWORD },
          cookie,
        })
      ).status,
    ).toBe(429)

    const plain = setup()
    const { cookie: plainCookie } = await signedIn(plain)
    expect(
      (
        await plain.call('POST', '/two-factor/backup-codes', {
          body: { password: GOOD_PASSWORD },
          cookie: plainCookie,
        })
      ).json.error.details,
    ).toEqual({ reason: 'not_enabled' })

    const stale = await withTwoFactor()
    stale.t.clock.advance(11 * 60 * 1000)
    expect(
      (
        await stale.t.call('POST', '/two-factor/backup-codes', {
          body: { password: GOOD_PASSWORD },
          cookie: stale.cookie,
        })
      ).json.error.code,
    ).toBe('REAUTH_REQUIRED')
  })
})

describe('password reset and two-factor', () => {
  async function requestReset(t: Tester) {
    t.mails.length = 0
    await t.call('POST', '/password/forgot', { body: { email: creds.email } })
    await t.mailed()
    return new URL(t.mails[0]!.url!).searchParams.get('token')!
  }

  it("removes a second factor that sits on an address nobody verified (the squatter's)", async () => {
    const t = setup()
    await t.call('POST', '/sign-up/email', { body: creds })
    const user = (await t.storage.users.byEmail(creds.email))!
    await t.storage.twoFactor.upsert(makeTwoFactor(user.id, { confirmedAt: t.clock.now() }))
    await t.storage.backupCodes.replaceAll(user.id, [uniqueHash()])
    await t.storage.users.update(user.id, { twoFactorEnabled: true })

    const token = await requestReset(t)
    await t.call('POST', '/password/reset', {
      body: { token, newPassword: 'my own new passphrase' },
    })

    expect(await t.storage.twoFactor.get(user.id)).toBeNull()
    expect(await t.storage.backupCodes.countRemaining(user.id)).toBe(0)
    expect((await t.storage.users.byId(user.id))!.twoFactorEnabled).toBe(false)
    expect(
      (
        await t.call('POST', '/sign-in/email', {
          body: { ...creds, password: 'my own new passphrase' },
        })
      ).json.user,
    ).toBeDefined()
  })

  it('leaves the second factor of a verified user alone: a reset does not switch it off', async () => {
    const { t, user } = await withTwoFactor()
    const token = await requestReset(t)
    await t.call('POST', '/password/reset', {
      body: { token, newPassword: 'my own new passphrase' },
    })
    expect((await t.storage.users.byId(user.id))!.twoFactorEnabled).toBe(true)
    expect(await t.storage.twoFactor.get(user.id)).not.toBeNull()
    const signIn = await t.call('POST', '/sign-in/email', {
      body: { ...creds, password: 'my own new passphrase' },
    })
    expect(signIn.json.twoFactorRequired).toBe(true)
  })
})
