import { describe, expect, it } from 'vitest'
import { codeFor } from './two-factor-helpers'
import { setupOAuth } from './oauth-helpers'

const ADA = { sub: 'g-1', email: 'ada@example.com', name: 'Ada' }

/** An OAuth-only user with two-factor enabled, signed out. */
async function oauthUserWithTwoFactor(overrides: Parameters<typeof setupOAuth>[1] = {}) {
  const t = await setupOAuth({}, overrides)
  const first = await t.signIn(ADA)
  const cookie = first.sessionCookie!
  const user = (await t.storage.users.byEmail('ada@example.com'))!
  const enabled = await t.call('POST', '/two-factor/enable', { cookie })
  const secret = enabled.json.secret as string
  const confirmed = await t.call('POST', '/two-factor/confirm', {
    body: { code: await codeFor(t, secret) },
    cookie,
  })
  t.clock.advance(30_000)
  await t.call('POST', '/sign-out', { cookie: t.cookieOf(confirmed.response) })
  return { t, user, secret }
}

describe('provider sign-in and two-factor', () => {
  it('with applyToOAuthSignIn: false the provider owns multi-factor: a direct session', async () => {
    const { t } = await oauthUserWithTwoFactor({ twoFactor: { applyToOAuthSignIn: false } })
    const r = await t.signIn(ADA)
    expect(r.response.headers.get('location')).toBe('http://localhost:8080/')
    expect(r.sessionCookie).toBeDefined()
  })

  it('by default it asks for the second factor first, and only then signs in', async () => {
    const methods: string[] = []
    const { t, user, secret } = await oauthUserWithTwoFactor({
      hooks: { 'session.created': (e) => void methods.push(e.method) },
    })
    methods.length = 0
    const r = await t.signIn(ADA, '?returnTo=%2Fdashboard%2F3')
    const location = new URL(r.response.headers.get('location')!)
    expect(location.origin + location.pathname).toBe('http://localhost:8080/two-factor')
    expect(r.sessionCookie).toBeUndefined()
    expect(await t.storage.sessions.listByUser(user.id)).toEqual([])
    expect(methods).toEqual([])

    const challenge = location.searchParams.get('challenge')!
    const done = await t.call('POST', '/two-factor/verify', {
      body: { challenge, code: await codeFor(t, secret) },
    })
    expect(done.status).toBe(200)
    expect(done.json.returnTo).toBe('/dashboard/3')
    const me = await t.call('GET', '/session', { cookie: t.cookieOf(done.response) })
    expect(me.json.session.amr).toEqual(['oauth:mock', 'totp'])
    expect(methods).toEqual(['mfa'])
  })

  it('does not change anything for users without two-factor, and a wrong code gets no session', async () => {
    const t = await setupOAuth({}, { twoFactor: { applyToOAuthSignIn: true } })
    expect((await t.signIn(ADA)).sessionCookie).toBeDefined()

    const { t: withTf } = await oauthUserWithTwoFactor({ twoFactor: { applyToOAuthSignIn: true } })
    const r = await withTf.signIn(ADA)
    const challenge = new URL(r.response.headers.get('location')!).searchParams.get('challenge')!
    const bad = await withTf.call('POST', '/two-factor/verify', {
      body: { challenge, code: '000000' },
    })
    expect(bad.json.error.code).toBe('MFA_INVALID_CODE')
    expect(bad.response.headers.getSetCookie()).toEqual([])
  })
})
