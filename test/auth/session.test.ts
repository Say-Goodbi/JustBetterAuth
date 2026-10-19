import { describe, expect, it } from 'vitest'
import { AuthError } from '../../src/core/errors'
import { GOOD_PASSWORD, setup } from './helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

async function signedIn() {
  const t = setup()
  const user = await t.signUpVerified()
  const { response } = await t.call('POST', '/sign-in/email', { body: creds })
  return { t, user, cookie: t.cookieOf(response) }
}

describe('GET /session', () => {
  it('is null without a cookie, with garbage, and with an expired session', async () => {
    const { t, cookie } = await signedIn()
    expect((await t.call('GET', '/session')).json).toBeNull()
    expect((await t.call('GET', '/session', { cookie: 'jba_session=garbage' })).json).toBeNull()
    t.clock.advance(8 * 24 * 3600 * 1000) // past the 7-day idle expiry
    const expired = await t.call('GET', '/session', { cookie })
    expect(expired.status).toBe(200)
    expect(expired.json).toBeNull()
  })

  it('is never cached', async () => {
    const { t, cookie } = await signedIn()
    const r = await t.call('GET', '/session', { cookie })
    expect(r.response.headers.get('cache-control')).toBe('no-store')
  })

  it('treats two different session cookies as no session (cookie tossing)', async () => {
    const { t, cookie } = await signedIn()
    const planted = await t.call('GET', '/session', { cookie: `${cookie}; jba_session=planted` })
    expect(planted.json).toBeNull()
  })

  it('treats a session whose user was deleted as no session', async () => {
    const { t, user, cookie } = await signedIn()
    await t.storage.users.delete(user.id)
    expect((await t.call('GET', '/session', { cookie })).json).toBeNull()
  })

  it('hides a session with an unfinished second factor, unless asked', async () => {
    const { t, user, cookie } = await signedIn()
    await t.storage.users.update(user.id, { twoFactorEnabled: true })
    const [session] = await t.storage.sessions.listByUser(user.id)
    await t.storage.sessions.update(session!.id, { mfaVerifiedAt: null })
    expect((await t.call('GET', '/session', { cookie })).json).toBeNull()
    const headers = new Headers({ cookie })
    expect(await t.auth.api.getSession(headers)).toBeNull()
    expect((await t.auth.api.getSession(headers, { allowPendingMfa: true }))?.user.id).toBe(user.id)
  })
})

describe('auth.api', () => {
  it('getSession returns public views only', async () => {
    const { t, user, cookie } = await signedIn()
    const result = await t.auth.api.getSession(new Headers({ cookie }))
    expect(result?.user.id).toBe(user.id)
    expect(JSON.stringify(result)).not.toContain('passwordHash')
    expect(JSON.stringify(result)).not.toContain('tokenHash')
  })

  it('requireFresh passes inside the window and throws REAUTH_REQUIRED after it', async () => {
    const { t, cookie } = await signedIn()
    const { session } = (await t.auth.api.getSession(new Headers({ cookie })))!
    expect(() => t.auth.api.requireFresh(session)).not.toThrow()
    t.clock.advance(11 * 60 * 1000)
    expect(() => t.auth.api.requireFresh(session)).toThrow(AuthError)
    expect(() => t.auth.api.requireFresh(session)).toThrow(
      expect.objectContaining({ code: 'REAUTH_REQUIRED' }),
    )
  })
})

describe('POST /sign-out', () => {
  it('revokes the session, clears the cookie, and the old token stops working', async () => {
    const { t, user, cookie } = await signedIn()
    const out = await t.call('POST', '/sign-out', { cookie })
    expect(out.json).toEqual({ status: 'signed_out' })
    expect(out.response.headers.getSetCookie()[0]).toMatch(/^jba_session=; .*Max-Age=0/)
    expect((await t.call('GET', '/session', { cookie })).json).toBeNull()
    expect(await t.storage.sessions.listByUser(user.id)).toEqual([])
  })

  it('succeeds, clearing the cookie, when nobody is signed in', async () => {
    const t = setup()
    const out = await t.call('POST', '/sign-out')
    expect(out.status).toBe(200)
    expect(out.response.headers.getSetCookie()).toHaveLength(1)
  })

  it('requires a same-origin request (a cross-site form cannot sign users out)', async () => {
    const { t, cookie } = await signedIn()
    const evil = await t.call('POST', '/sign-out', {
      cookie,
      headers: { origin: 'https://evil.example' },
    })
    expect(evil.status).toBe(403)
    expect(evil.json.error.code).toBe('CSRF_ORIGIN_MISMATCH')
    expect((await t.call('GET', '/session', { cookie })).json).not.toBeNull()
  })
})
