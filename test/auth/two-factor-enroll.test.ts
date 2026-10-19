import { describe, expect, it } from 'vitest'
import { createSealer } from '../../src/vault/seal'
import { setup } from './helpers'
import { codeFor, enableFor, GOOD_PASSWORD, signedIn } from './two-factor-helpers'

describe('POST /two-factor/enable', () => {
  it('creates an inactive enrollment and returns the secret and the otpauth URI', async () => {
    const t = setup({ twoFactor: { issuer: 'Dashboard' } })
    const { user, cookie } = await signedIn(t)
    const r = await t.call('POST', '/two-factor/enable', {
      body: { password: GOOD_PASSWORD },
      cookie,
    })
    expect(r.status).toBe(200)
    expect(r.json.secret).toMatch(/^[A-Z2-7]{32}$/)
    expect(r.json.otpauthUri).toBe(
      `otpauth://totp/Dashboard:ada%40example.com?secret=${r.json.secret}&issuer=Dashboard&algorithm=SHA1&digits=6&period=30`,
    )
    const row = (await t.storage.twoFactor.get(user.id))!
    expect(row.confirmedAt).toBeNull()
    expect((await t.storage.users.byId(user.id))!.twoFactorEnabled).toBe(false)
    // nothing about signing in changed yet
    expect(
      (
        await t.call('POST', '/sign-in/email', {
          body: { email: 'ada@example.com', password: 'correct horse battery' },
          ip: '198.51.100.77',
        })
      ).status,
    ).toBe(200)
  })

  it('stores the secret sealed under the user id, never in the clear', async () => {
    const t = setup()
    const { user, cookie } = await signedIn(t)
    const r = await t.call('POST', '/two-factor/enable', {
      body: { password: GOOD_PASSWORD },
      cookie,
    })
    const row = (await t.storage.twoFactor.get(user.id))!
    expect(Buffer.from(row.secretEnc).toString('latin1')).not.toContain(r.json.secret)
    const sealer = createSealer(t.options.vault)
    const open = (rowId: string, column = 'totp') =>
      sealer.open({ rowId, column, ciphertext: row.secretEnc, keyVersion: row.encKeyVersion })
    expect(await open(user.id)).toBe(r.json.secret)
    await expect(open('another-user')).rejects.toMatchObject({ code: 'DECRYPT_FAILED' })
    await expect(open(user.id, 'access')).rejects.toMatchObject({ code: 'DECRYPT_FAILED' })
    expect(JSON.stringify(t.logs)).not.toContain(r.json.secret)
  })

  it('needs a session and a recent sign-in', async () => {
    const t = setup()
    const { cookie } = await signedIn(t)
    expect((await t.call('POST', '/two-factor/enable')).json.error.code).toBe('UNAUTHENTICATED')
    t.clock.advance(11 * 60 * 1000)
    expect(
      (await t.call('POST', '/two-factor/enable', { body: { password: GOOD_PASSWORD }, cookie }))
        .json.error.code,
    ).toBe('REAUTH_REQUIRED')
  })

  it('starting again before confirming replaces the pending secret', async () => {
    const t = setup()
    const { cookie } = await signedIn(t)
    const first = await t.call('POST', '/two-factor/enable', {
      body: { password: GOOD_PASSWORD },
      cookie,
    })
    const second = await t.call('POST', '/two-factor/enable', {
      body: { password: GOOD_PASSWORD },
      cookie,
    })
    expect(second.json.secret).not.toBe(first.json.secret)
    const stale = await t.call('POST', '/two-factor/confirm', {
      body: { code: await codeFor(t, first.json.secret) },
      cookie,
    })
    expect(stale.json.error.code).toBe('MFA_INVALID_CODE')
    const ok = await t.call('POST', '/two-factor/confirm', {
      body: { code: await codeFor(t, second.json.secret) },
      cookie,
    })
    expect(ok.status).toBe(200)
  })

  it('refuses to start over for a user who already has two-factor (that would switch it off)', async () => {
    const t = setup()
    const { user, cookie } = await signedIn(t)
    const enabled = await enableFor(t, cookie)
    const again = await t.call('POST', '/two-factor/enable', {
      body: { password: GOOD_PASSWORD },
      cookie: enabled.cookie,
    })
    expect(again.status).toBe(400)
    expect(again.json.error.details).toEqual({ reason: 'already_enabled' })
    expect((await t.storage.twoFactor.get(user.id))!.confirmedAt).not.toBeNull()
  })

  it('limits starts per user', async () => {
    const t = setup()
    const { cookie } = await signedIn(t)
    for (let i = 0; i < 5; i++)
      await t.call('POST', '/two-factor/enable', { body: { password: GOOD_PASSWORD }, cookie })
    expect(
      (await t.call('POST', '/two-factor/enable', { body: { password: GOOD_PASSWORD }, cookie }))
        .status,
    ).toBe(429)
  })
})

describe('POST /two-factor/confirm', () => {
  it('turns two-factor on, shows ten backup codes once, and stores only their hashes', async () => {
    const t = setup()
    const { user, cookie } = await signedIn(t)
    const enabled = await enableFor(t, cookie)
    expect(enabled.status).toBe(200)
    expect(enabled.backupCodes).toHaveLength(10)
    for (const code of enabled.backupCodes)
      expect(code).toMatch(/^[A-HJKMNP-Z2-9]{4}(-[A-HJKMNP-Z2-9]{4}){3}$/)
    expect((await t.storage.users.byId(user.id))!.twoFactorEnabled).toBe(true)
    expect((await t.storage.twoFactor.get(user.id))!.confirmedAt).toEqual(t.clock.now())
    expect(await t.storage.backupCodes.countRemaining(user.id)).toBe(10)
    expect(JSON.stringify(t.logs)).not.toContain(enabled.backupCodes[0]!)
  })

  it('records the confirming time step as used, so that code cannot be replayed', async () => {
    const t = setup()
    const { user, cookie } = await signedIn(t)
    await enableFor(t, cookie)
    const row = (await t.storage.twoFactor.get(user.id))!
    const step = Math.floor(t.clock.now().getTime() / 1000 / 30)
    expect(row.lastUsedStep).toBe(step)
  })

  it('ends the other sessions and gives this one a new token', async () => {
    const t = setup()
    const { user, cookie } = await signedIn(t)
    const other = await t.call('POST', '/sign-in/email', {
      body: { email: 'ada@example.com', password: 'correct horse battery' },
      ip: '198.51.100.55',
    })
    const enabled = await enableFor(t, cookie)
    expect(enabled.cookie).not.toBe(cookie)
    expect((await t.call('GET', '/session', { cookie })).json).toBeNull()
    expect(
      (await t.call('GET', '/session', { cookie: t.cookieOf(other.response) })).json,
    ).toBeNull()
    expect((await t.call('GET', '/session', { cookie: enabled.cookie })).json.user.id).toBe(user.id)
    expect(await t.storage.sessions.listByUser(user.id)).toHaveLength(1)
  })

  it('accepts a code from the neighbouring step, and refuses wrong, malformed and foreign codes', async () => {
    const t = setup()
    const { cookie } = await signedIn(t)
    const secret = (
      await t.call('POST', '/two-factor/enable', { body: { password: GOOD_PASSWORD }, cookie })
    ).json.secret as string
    for (const code of ['000000', '12345', 'abcdef', '', await codeFor(t, secret, 3)]) {
      const r = await t.call('POST', '/two-factor/confirm', { body: { code }, cookie })
      expect(r.json.error.code, code).toBe('MFA_INVALID_CODE')
    }
    expect(
      (
        await t.call('POST', '/two-factor/confirm', {
          body: { code: await codeFor(t, secret, -1) },
          cookie,
        })
      ).status,
    ).toBe(200)
  })

  it('needs a pending enrollment, and cannot be done twice', async () => {
    const t = setup()
    const { cookie } = await signedIn(t)
    const none = await t.call('POST', '/two-factor/confirm', { body: { code: '123456' }, cookie })
    expect(none.json.error.details).toEqual({ reason: 'not_pending' })
    const enabled = await enableFor(t, cookie)
    t.clock.advance(30_000)
    const again = await t.call('POST', '/two-factor/confirm', {
      body: { code: await codeFor(t, enabled.secret) },
      cookie: enabled.cookie,
    })
    expect(again.json.error.details).toEqual({ reason: 'not_pending' })
  })

  it('lets only one of two simultaneous confirmations through', async () => {
    const t = setup()
    const { user, cookie } = await signedIn(t)
    const secret = (
      await t.call('POST', '/two-factor/enable', { body: { password: GOOD_PASSWORD }, cookie })
    ).json.secret as string
    const code = await codeFor(t, secret)
    const results = await Promise.all([
      t.call('POST', '/two-factor/confirm', { body: { code }, cookie }),
      t.call('POST', '/two-factor/confirm', { body: { code }, cookie }),
    ])
    expect(results.filter((r) => r.status === 200)).toHaveLength(1)
    expect(await t.storage.backupCodes.countRemaining(user.id)).toBe(10)
  })

  it('limits wrong guesses per user, and needs a recent sign-in', async () => {
    const t = setup()
    const { cookie } = await signedIn(t)
    await t.call('POST', '/two-factor/enable', { body: { password: GOOD_PASSWORD }, cookie })
    for (let i = 0; i < 10; i++)
      await t.call('POST', '/two-factor/confirm', { body: { code: '000000' }, cookie })
    expect(
      (await t.call('POST', '/two-factor/confirm', { body: { code: '000000' }, cookie })).status,
    ).toBe(429)
    t.clock.advance(16 * 60 * 1000)
    expect(
      (await t.call('POST', '/two-factor/confirm', { body: { code: '000000' }, cookie })).json.error
        .code,
    ).toBe('REAUTH_REQUIRED')
  })

  it('runs the twoFactor.enabled hook', async () => {
    const events: unknown[] = []
    const t = setup({ hooks: { 'twoFactor.enabled': (e) => void events.push(e) } })
    const { user, cookie } = await signedIn(t)
    await enableFor(t, cookie)
    expect(events).toEqual([{ userId: user.id }])
  })
})
