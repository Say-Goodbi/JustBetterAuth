import { describe, expect, it } from 'vitest'
import { GOOD_PASSWORD, setup } from './helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

async function withSessions() {
  const t = setup()
  const user = await t.signUpVerified()
  const a = await t.call('POST', '/sign-in/email', { body: creds })
  t.clock.advance(1000) // so "newest" is well defined
  const b = await t.call('POST', '/sign-in/email', { body: creds, ip: '198.51.100.2' })
  return { t, user, a: t.cookieOf(a.response), b: t.cookieOf(b.response) }
}

describe('auth.api session management', () => {
  it('listSessions returns public views, newest first', async () => {
    const { t, user } = await withSessions()
    const sessions = await t.auth.api.listSessions(user.id)
    expect(sessions).toHaveLength(2)
    expect(JSON.stringify(sessions)).not.toContain('tokenHash')
    expect(await t.auth.api.listSessions('00000000-0000-4000-8000-000000000000')).toEqual([])
  })

  it('revokeSession ends one session, and refuses sessions of other users', async () => {
    const { t, user, a, b } = await withSessions()
    const [newest] = await t.auth.api.listSessions(user.id)
    await t.auth.api.revokeSession(user.id, newest!.id)
    expect((await t.call('GET', '/session', { cookie: b })).json).toBeNull()
    expect((await t.call('GET', '/session', { cookie: a })).json).not.toBeNull()

    const grace = await t.signUpVerified('grace@example.com')
    await expect(t.auth.api.revokeSession(grace.id, newest!.id)).rejects.toMatchObject({
      code: 'NOT_FOUND',
    })
  })

  it('revokeAllSessions ends every session, or all but one', async () => {
    const { t, user, a, b } = await withSessions()
    const sessions = await t.auth.api.listSessions(user.id)
    await t.auth.api.revokeAllSessions(user.id, { except: sessions[0]!.id })
    expect(await t.auth.api.listSessions(user.id)).toHaveLength(1)
    await t.auth.api.revokeAllSessions(user.id)
    expect(await t.auth.api.listSessions(user.id)).toEqual([])
    expect((await t.call('GET', '/session', { cookie: a })).json).toBeNull()
    expect((await t.call('GET', '/session', { cookie: b })).json).toBeNull()
  })

  it('deleteUser removes the user, their sessions and their pending links', async () => {
    const { t, user, a } = await withSessions()
    await t.auth.api.deleteUser(user.id)
    expect(await t.storage.users.byId(user.id)).toBeNull()
    expect((await t.call('GET', '/session', { cookie: a })).json).toBeNull()
    await t.auth.api.deleteUser(user.id) // deleting twice is harmless
  })
})

describe('auth.api.cleanup', () => {
  it('deletes expired sessions and expired or used links, and says how many', async () => {
    const t = setup()
    await t.signUpVerified() // leaves one live verification link
    await t.call('POST', '/sign-in/email', { body: creds })
    expect(await t.auth.api.cleanup()).toEqual({ sessions: 0, verifications: 0 })

    t.clock.advance(31 * 24 * 3600 * 1000)
    expect(await t.auth.api.cleanup()).toEqual({ sessions: 1, verifications: 1 })
    expect(await t.auth.api.cleanup()).toEqual({ sessions: 0, verifications: 0 })
  })

  it('takes an explicit time', async () => {
    const t = setup()
    await t.signUpVerified()
    const later = new Date(t.clock.now().getTime() + 25 * 3600 * 1000)
    expect(await t.auth.api.cleanup(later)).toEqual({ sessions: 0, verifications: 1 })
  })
})

describe('auth.api.createUser', () => {
  it('creates a user who signs in with the password, verified when asked, and runs the hook', async () => {
    const created: string[] = []
    const t = setup({ hooks: { 'user.created': ({ user }) => void created.push(user.email) } })
    const user = await t.auth.api.createUser({
      email: ' Demo@Example.COM ',
      password: GOOD_PASSWORD,
      name: 'Demo',
      emailVerified: true,
    })
    expect(user).toMatchObject({ email: 'demo@example.com', name: 'Demo', emailVerified: true })
    expect(created).toEqual(['demo@example.com']) // awaited, not fire-and-forget
    expect(t.mails).toEqual([])
    const signIn = await t.call('POST', '/sign-in/email', {
      body: { email: 'demo@example.com', password: GOOD_PASSWORD },
    })
    expect(signIn.response.status).toBe(200)
  })

  it('leaves the address unverified by default: signing in asks for the verification', async () => {
    const t = setup()
    const user = await t.auth.api.createUser({ email: 'ada@example.com', password: GOOD_PASSWORD })
    expect(user).toMatchObject({ emailVerified: false })
    const signIn = await t.call('POST', '/sign-in/email', { body: creds })
    expect(signIn.json).toMatchObject({ error: { code: 'EMAIL_NOT_VERIFIED' } })
  })

  it('returns null for a taken address and leaves its user alone', async () => {
    const t = setup()
    const first = await t.signUpVerified()
    expect(
      await t.auth.api.createUser({ email: 'ADA@example.com', password: 'another long password' }),
    ).toBeNull()
    const signIn = await t.call('POST', '/sign-in/email', { body: creds })
    expect(signIn.response.status).toBe(200)
    expect(
      (await t.auth.api.getSession(new Headers({ cookie: t.cookieOf(signIn.response) })))!.user.id,
    ).toBe(first.id)
  })

  it('applies the password policy', async () => {
    const t = setup()
    await expect(
      t.auth.api.createUser({ email: 'ada@example.com', password: 'short' }),
    ).rejects.toMatchObject({ code: 'WEAK_PASSWORD' })
  })
})
