import { describe, expect, it, vi } from 'vitest'
import { createAuth } from '../../src/auth/create-auth'
import { ConfigError } from '../../src/core/errors'
import { github } from '../../src/providers'
import { setup } from './helpers'
import { setupOAuth } from './oauth-helpers'
import { codeFor, enableFor, GOOD_PASSWORD, signedIn } from './two-factor-helpers'

const errorCodeOf = (response: Response) =>
  new URL(response.headers.get('location')!).searchParams.get('code')

describe('signUp.enabled: false (invite-only)', () => {
  it('removes password sign-up and refuses new users from a provider', async () => {
    const t = await setupOAuth({}, { signUp: { enabled: false } })
    const r = await t.call('POST', '/sign-up/email', {
      body: { email: 'new@example.com', password: GOOD_PASSWORD },
    })
    expect(r.status).toBe(404)

    const fresh = await t.signIn({ sub: 'stranger', email: 'stranger@example.com', name: 'S' })
    expect(errorCodeOf(fresh.response)).toBe('SIGN_IN_REFUSED')
    expect(await t.storage.users.byEmail('stranger@example.com')).toBeNull()
  })

  it('still signs in invited users, by password and by provider', async () => {
    const t = await setupOAuth({}, { signUp: { enabled: false } })
    await t.auth.api.createUser({ email: 'ada@example.com', password: GOOD_PASSWORD, emailVerified: true })
    const password = await t.call('POST', '/sign-in/email', {
      body: { email: 'ada@example.com', password: GOOD_PASSWORD },
    })
    expect(password.status).toBe(200)
    // The mock provider vouches for ada@example.com: it joins the invited user.
    const provider = await t.signIn()
    expect(provider.sessionCookie).toBeDefined()
  })
})

describe('twoFactor switches', () => {
  it('enabled: false stops new enrolment but keeps enrolled users working', async () => {
    const t = setup()
    const { cookie } = await signedIn(t)
    const enrolled = await enableFor(t, cookie)
    t.clock.advance(30_000)

    const off = createAuth({ ...t.options, twoFactor: { enabled: false } })
    const call = (path: string, body: unknown, extra: Record<string, string> = {}) =>
      off.handler(
        new Request(`${t.options.baseUrl}/api/auth${path}`, {
          method: 'POST',
          headers: { origin: t.options.baseUrl, 'content-type': 'application/json', ...extra },
          body: JSON.stringify(body),
        }),
        { ip: '203.0.113.7' },
      )

    expect((await call('/two-factor/enable', { password: GOOD_PASSWORD }, { cookie: enrolled.cookie })).status).toBe(404)
    const first = (await (await call('/sign-in/email', { email: 'ada@example.com', password: GOOD_PASSWORD })).json()) as {
      twoFactorRequired: boolean
      challenge: string
    }
    expect(first.twoFactorRequired).toBe(true)
    const second = await call('/two-factor/verify', {
      challenge: first.challenge,
      code: await codeFor(t, enrolled.secret),
    })
    expect(second.status).toBe(200)
  })

  it('backupCodeCount sets how many backup codes are handed out', async () => {
    const t = setup({ twoFactor: { backupCodeCount: 6 } })
    const { cookie } = await signedIn(t)
    expect((await enableFor(t, cookie)).backupCodes).toHaveLength(6)
    expect(() => setup({ twoFactor: { backupCodeCount: 2 } })).toThrow(ConfigError)
  })
})

describe('accountLinking.enabled: false', () => {
  it('refuses intent=link and native linking, and still signs in', async () => {
    const t = await setupOAuth(
      {},
      { accountLinking: { enabled: false }, native: { enabled: true, redirects: ['app:/cb'] } },
    )
    const { cookie } = await t.passwordUser('bob@example.com')
    expect((await t.start('?intent=link', cookie)).status).toBe(404)
    const native = await t.call('POST', `/oauth/${t.mock.provider.id}/native-link`, { body: {} })
    expect(native.status).toBe(404)
    expect((await t.signIn()).sessionCookie).toBeDefined()
  })
})

describe('session cookie options', () => {
  it('sameSite: strict marks the cookie Strict, on sign-in and sign-out', async () => {
    const t = setup({ session: { sameSite: 'strict' } })
    const { cookie } = await signedIn(t)
    const out = await t.call('POST', '/sign-out', { cookie })
    expect(out.response.headers.getSetCookie()[0]).toContain('SameSite=Strict')
    const again = await t.call('POST', '/sign-in/email', {
      body: { email: 'ada@example.com', password: GOOD_PASSWORD },
    })
    expect(again.response.headers.getSetCookie()[0]).toContain('SameSite=Strict')
  })

  it('cookieDomain shares the cookie with subdomains under the __Secure- prefix', async () => {
    const t = setup({ baseUrl: 'https://app.example.com', session: { cookieDomain: 'Example.com' } })
    await t.signUpVerified()
    const r = await t.call('POST', '/sign-in/email', {
      body: { email: 'ada@example.com', password: GOOD_PASSWORD },
    })
    const line = r.response.headers.getSetCookie()[0]!
    expect(line).toMatch(/^__Secure-jba_session=/)
    expect(line).toContain('Domain=example.com')
    expect(line).toContain('Secure')
    // The cookie it set is the one it reads.
    const me = await t.call('GET', '/session', { cookie: line.split(';')[0]! })
    expect(me.json.user.email).toBe('ada@example.com')
  })

  it('refuses a domain that does not cover the base URL, and __Host- with a domain', () => {
    const https = { baseUrl: 'https://app.example.com' }
    expect(() => setup({ ...https, session: { cookieDomain: 'other.com' } })).toThrow(ConfigError)
    expect(() => setup({ ...https, session: { cookieDomain: 'ple.com' } })).toThrow(ConfigError)
    expect(() => setup({ ...https, session: { cookieDomain: 'a b' } })).toThrow(ConfigError)
    expect(() =>
      setup({ ...https, session: { cookieDomain: 'example.com', cookieName: '__Host-s' } }),
    ).toThrow(ConfigError)
  })
})

describe('session.maxPerUser', () => {
  it('ends the least recently used sessions past the cap and tells the hook', async () => {
    const revoked = vi.fn()
    const t = setup({ session: { maxPerUser: 2 }, hooks: { 'session.revoked': revoked } })
    const user = await t.signUpVerified()
    const signIn = async () =>
      t.cookieOf(
        (
          await t.call('POST', '/sign-in/email', {
            body: { email: 'ada@example.com', password: GOOD_PASSWORD },
          })
        ).response,
      )
    const a = await signIn()
    t.clock.advance(120_000)
    const b = await signIn()
    t.clock.advance(120_000)
    await t.call('GET', '/session', { cookie: a }) // a is now used more recently than b
    t.clock.advance(120_000)
    const c = await signIn()

    expect(await t.storage.sessions.listByUser(user.id)).toHaveLength(2)
    expect((await t.call('GET', '/session', { cookie: b })).json).toBeNull()
    expect((await t.call('GET', '/session', { cookie: a })).json.user.id).toBe(user.id)
    expect((await t.call('GET', '/session', { cookie: c })).json.user.id).toBe(user.id)
    expect(revoked).toHaveBeenCalledWith(expect.objectContaining({ reason: 'session_limit' }))
  })
})

describe('provider enabled flag', () => {
  it('leaves out a provider configured with enabled: false', async () => {
    const off = github({ clientId: 'id', clientSecret: 'secret', enabled: false })
    const t = setup({ providers: [off] })
    expect((await t.call('GET', '/oauth/github/start')).status).toBe(404)
    const on = setup({ providers: [github({ clientId: 'id', clientSecret: 'secret' })] })
    expect((await on.call('GET', '/oauth/github/start')).status).toBe(302)
  })
})
