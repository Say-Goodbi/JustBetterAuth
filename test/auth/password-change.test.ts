import { describe, expect, it } from 'vitest'
import { GOOD_PASSWORD, setup } from './helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }
const NEW_PASSWORD = 'a brand new passphrase'

async function signedIn(overrides: Parameters<typeof setup>[0] = {}) {
  const t = setup(overrides)
  const user = await t.signUpVerified()
  const first = await t.call('POST', '/sign-in/email', { body: creds })
  const second = await t.call('POST', '/sign-in/email', { body: creds, ip: '198.51.100.2' })
  t.mails.length = 0
  return { t, user, cookie: t.cookieOf(first.response), other: t.cookieOf(second.response) }
}

const change = { currentPassword: GOOD_PASSWORD, newPassword: NEW_PASSWORD }

describe('POST /password/change', () => {
  it('changes the password, issues a new session token, and ends every other session', async () => {
    const { t, user, cookie, other } = await signedIn()
    const r = await t.call('POST', '/password/change', { body: change, cookie })
    expect(r.json).toEqual({ status: 'password_changed' })

    const fresh = t.cookieOf(r.response)
    expect(fresh).not.toBe(cookie)
    expect((await t.call('GET', '/session', { cookie })).json).toBeNull() // the old token
    expect((await t.call('GET', '/session', { cookie: other })).json).toBeNull()
    expect((await t.call('GET', '/session', { cookie: fresh })).json.user.id).toBe(user.id)
    expect(await t.storage.sessions.listByUser(user.id)).toHaveLength(1)

    expect(
      (await t.call('POST', '/sign-in/email', { body: creds, ip: '198.51.100.3' })).status,
    ).toBe(401)
    expect(
      (
        await t.call('POST', '/sign-in/email', {
          body: { ...creds, password: NEW_PASSWORD },
          ip: '198.51.100.4',
        })
      ).status,
    ).toBe(200)
    await t.mailed()
    expect(t.mails[0]).toMatchObject({ type: 'password_changed', to: 'ada@example.com' })
  })

  it('keeps other sessions when asked to', async () => {
    const { t, cookie, other } = await signedIn()
    await t.call('POST', '/password/change', {
      body: { ...change, revokeOtherSessions: false },
      cookie,
    })
    expect((await t.call('GET', '/session', { cookie: other })).json).not.toBeNull()
  })

  it('does not make the session fresh again, and does not extend its hard expiry', async () => {
    const { t, user, cookie } = await signedIn()
    const [before] = (await t.storage.sessions.listByUser(user.id)).filter(
      (s) => s.ip !== '198.51.100.2',
    )
    t.clock.advance(5 * 60 * 1000)
    const r = await t.call('POST', '/password/change', { body: change, cookie })
    const after = (await t.storage.sessions.listByUser(user.id))[0]!
    expect(after.createdAt).toEqual(before!.createdAt)
    expect(after.absoluteExpiresAt).toEqual(before!.absoluteExpiresAt)
    t.clock.advance(6 * 60 * 1000) // 11 minutes after the sign-in
    const again = await t.call('POST', '/password/change', {
      body: { currentPassword: NEW_PASSWORD, newPassword: 'yet another passphrase' },
      cookie: t.cookieOf(r.response),
    })
    expect(again.json.error.code).toBe('REAUTH_REQUIRED')
  })

  it('refuses a wrong current password, without changing anything', async () => {
    const { t, user, cookie } = await signedIn()
    const r = await t.call('POST', '/password/change', {
      body: { ...change, currentPassword: 'not my password' },
      cookie,
    })
    expect(r.status).toBe(401)
    expect(r.json.error.code).toBe('INVALID_CREDENTIALS')
    expect((await t.storage.users.byId(user.id))!.passwordHash).toBe(`fake$${GOOD_PASSWORD}`)
    expect(await t.storage.sessions.listByUser(user.id)).toHaveLength(2)
  })

  it('limits wrong guesses of the current password per user, whatever the client address', async () => {
    const { t, cookie } = await signedIn()
    for (let i = 0; i < 5; i++) {
      await t.call('POST', '/password/change', {
        body: { ...change, currentPassword: 'not my password' },
        cookie,
        ip: `198.51.100.${i + 20}`,
      })
    }
    const limited = await t.call('POST', '/password/change', {
      body: change,
      cookie,
      ip: '198.51.100.99',
    })
    expect(limited.status).toBe(429)
  })

  it('refuses a weak new password and a user who has no password', async () => {
    const { t, user, cookie } = await signedIn()
    const weak = await t.call('POST', '/password/change', {
      body: { ...change, newPassword: 'short' },
      cookie,
    })
    expect(weak.json.error.code).toBe('WEAK_PASSWORD')
    await t.storage.users.update(user.id, { passwordHash: null })
    const none = await t.call('POST', '/password/change', { body: change, cookie })
    expect(none.json.error.code).toBe('INVALID_CREDENTIALS')
  })

  it('needs a session and a recent sign-in', async () => {
    const { t, cookie } = await signedIn()
    expect((await t.call('POST', '/password/change', { body: change })).json.error.code).toBe(
      'UNAUTHENTICATED',
    )
    t.clock.advance(11 * 60 * 1000)
    expect(
      (await t.call('POST', '/password/change', { body: change, cookie })).json.error.code,
    ).toBe('REAUTH_REQUIRED')
  })

  it('runs the password.changed hook', async () => {
    const seen: unknown[] = []
    const { t, cookie } = await signedIn({
      hooks: { 'password.changed': (e) => void seen.push(e) },
    })
    await t.call('POST', '/password/change', { body: change, cookie })
    expect(seen).toEqual([{ userId: expect.any(String) }])
  })
})
