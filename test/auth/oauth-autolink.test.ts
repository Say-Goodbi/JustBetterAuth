import { describe, expect, it } from 'vitest'
import { GOOD_PASSWORD, setupOAuth } from './oauth-helpers'

const ADA = { sub: 'g-1', email: 'ada@example.com', name: 'Ada' }
const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

const errorCodeOf = (response: Response) =>
  new URL(response.headers.get('location')!).searchParams.get('code')

describe('signing in with a provider when the email matches an existing user', () => {
  it('links a trusted email to a verified user and signs them in (S16)', async () => {
    const t = await setupOAuth()
    const user = await t.signUpVerified()
    const r = await t.signIn(ADA)
    expect(r.response.headers.get('location')).toBe('http://localhost:8080/')
    expect((await t.call('GET', '/session', { cookie: r.sessionCookie! })).json.user.id).toBe(
      user.id,
    )

    const accounts = await t.storage.accounts.listByUser(user.id)
    expect(accounts).toHaveLength(1)
    expect(accounts[0]).toMatchObject({
      provider: 'mock',
      providerAccountId: 'g-1',
      isLoginIdentity: true,
      emailTrusted: true,
    })
    // a verified user keeps their password and their other sessions
    expect((await t.storage.users.byId(user.id))!.passwordHash).not.toBeNull()
  })

  it('matches the address however it is spelled', async () => {
    const t = await setupOAuth()
    const user = await t.signUpVerified()
    const r = await t.signIn({ ...ADA, email: ' ADA@Example.COM ' })
    expect((await t.call('GET', '/session', { cookie: r.sessionCookie! })).json.user.id).toBe(
      user.id,
    )
    expect(await t.storage.users.byEmail('ada@example.com')).not.toBeNull()
  })

  it('signs the same user in directly the next time, without matching by email again', async () => {
    const t = await setupOAuth()
    const user = await t.signUpVerified()
    await t.signIn(ADA)
    await t.storage.users.update(user.id, { email: 'changed@example.com' })
    const again = await t.signIn(ADA)
    expect((await t.call('GET', '/session', { cookie: again.sessionCookie! })).json.user.id).toBe(
      user.id,
    )
    expect(await t.storage.accounts.listByUser(user.id)).toHaveLength(1)
  })

  it('applies the takeover guard to an unverified user: password gone, sessions and links revoked, address verified (S17)', async () => {
    const t = await setupOAuth({}, { emailPassword: { requireEmailVerification: false } })
    // an attacker registers the victim's address with a password they know, and is signed in
    await t.call('POST', '/sign-up/email', { body: creds })
    await t.mailed()
    const attackerSession = await t.call('POST', '/sign-in/email', { body: creds })
    const attackerCookie = t.cookieOf(attackerSession.response)
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    const verifyToken = new URL(t.mails[0]!.url!).searchParams.get('token')!
    await t.call('POST', '/password/forgot', { body: { email: creds.email } })
    await t.mailed(2)
    const resetToken = new URL(t.mails[1]!.url!).searchParams.get('token')!

    // the real owner signs in with the provider
    const r = await t.signIn(ADA)
    expect((await t.call('GET', '/session', { cookie: r.sessionCookie! })).json.user.id).toBe(
      user.id,
    )

    const after = (await t.storage.users.byId(user.id))!
    expect(after.passwordHash).toBeNull()
    expect(after.emailVerifiedAt).not.toBeNull()
    expect((await t.call('GET', '/session', { cookie: attackerCookie })).json).toBeNull()
    expect(
      (await t.call('POST', '/sign-in/email', { body: creds, ip: '198.51.100.9' })).status,
    ).toBe(401)
    expect(
      (await t.call('POST', '/email/verify', { body: { token: verifyToken } })).json.error.code,
    ).toBe('TOKEN_INVALID')
    expect(
      (
        await t.call('POST', '/password/reset', {
          body: { token: resetToken, newPassword: 'attacker chosen passphrase' },
        })
      ).json.error.code,
    ).toBe('TOKEN_INVALID')
    // only the provider session exists now
    expect(await t.storage.sessions.listByUser(user.id)).toHaveLength(1)
  })

  it('lets the rightful owner set a password afterwards through the reset flow', async () => {
    const t = await setupOAuth()
    await t.call('POST', '/sign-up/email', { body: creds })
    await t.signIn(ADA)
    t.mails.length = 0
    await t.call('POST', '/password/forgot', { body: { email: creds.email } })
    await t.mailed()
    const token = new URL(t.mails[0]!.url!).searchParams.get('token')!
    expect(
      (
        await t.call('POST', '/password/reset', {
          body: { token, newPassword: 'my own new passphrase' },
        })
      ).status,
    ).toBe(200)
    expect(
      (
        await t.call('POST', '/sign-in/email', {
          body: { ...creds, password: 'my own new passphrase' },
        })
      ).status,
    ).toBe(200)
  })

  it('refuses an untrusted email that matches an existing user, and links nothing (S18)', async () => {
    const t = await setupOAuth()
    const user = await t.signUpVerified()
    const r = await t.signIn({ ...ADA, emailVerified: false })
    expect(errorCodeOf(r.response)).toBe('EMAIL_EXISTS_UNTRUSTED')
    expect(r.sessionCookie).toBeUndefined()
    expect(await t.storage.accounts.listByUser(user.id)).toEqual([])
    expect((await t.storage.users.byId(user.id))!.passwordHash).not.toBeNull()
  })

  it('does not apply the takeover guard to an untrusted match either', async () => {
    const t = await setupOAuth()
    await t.call('POST', '/sign-up/email', { body: creds })
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    await t.signIn({ ...ADA, emailVerified: false })
    expect((await t.storage.users.byId(user.id))!.passwordHash).not.toBeNull()
  })

  it('refuses when the user already signs in with another account of this provider, changing nothing', async () => {
    const t = await setupOAuth()
    const user = await t.signUpVerified()
    await t.signIn(ADA) // links account g-1 as the sign-in account
    const r = await t.signIn({ ...ADA, sub: 'g-2' }) // a different account, same trusted email
    expect(errorCodeOf(r.response)).toBe('ACCOUNT_NOT_LOGIN_IDENTITY')
    expect(r.sessionCookie).toBeUndefined()
    expect((await t.storage.accounts.listByUser(user.id)).map((a) => a.providerAccountId)).toEqual([
      'g-1',
    ])
  })

  it('runs account.linked with intent login, and no user.created, for an auto-link', async () => {
    const events: string[] = []
    const t = await setupOAuth(
      {},
      {
        hooks: {
          'user.created': () => void events.push('user.created'),
          'account.linked': (e) => void events.push(`account.linked:${e.intent}`),
        },
      },
    )
    await t.signUpVerified()
    events.length = 0 // sign-up fired user.created
    await t.signIn(ADA)
    expect(events).toEqual(['account.linked:login'])
  })

  it('signs both browsers in when two sign-ins for the same trusted address race to link it', async () => {
    const t = await setupOAuth()
    const user = await t.signUpVerified()
    const lookup = t.storage.accounts.byProvider.bind(t.storage.accounts)
    let arrived = 0
    let release!: () => void
    const bothArrived = new Promise<void>((resolve) => (release = resolve))
    t.storage.accounts.byProvider = async (provider, accountId) => {
      const found = await lookup(provider, accountId)
      if (arrived < 2) {
        arrived++
        if (arrived === 2) release()
        await bothArrived
      }
      return found
    }
    const [a, b] = await Promise.all([t.signIn(ADA), t.signIn(ADA)])
    expect(a.sessionCookie).toBeDefined()
    expect(b.sessionCookie).toBeDefined()
    expect(await t.storage.accounts.listByUser(user.id)).toHaveLength(1)
  })
})
