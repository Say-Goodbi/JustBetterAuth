import { describe, expect, it } from 'vitest'
import { ConfigError } from '../../src/core/errors'
import { randomToken } from '../../src/crypto/random'
import { challengeFor } from '../../src/oauth/pkce'
import { ORIGIN, setup } from './helpers'
import { setupOAuth } from './oauth-helpers'
import { codeFor, enableFor } from './two-factor-helpers'

const APP = 'com.example.app:/auth'
const native = { native: { enabled: true, redirects: [APP] } }

/** The app's side: a PKCE pair of its own, and the start URL it opens in the system browser. */
async function appPkce() {
  const verifier = randomToken(32)
  return { verifier, challenge: await challengeFor(verifier) }
}

function exchange(t: Awaited<ReturnType<typeof setupOAuth>>, body: unknown) {
  return t.auth.handler(
    new Request(`${ORIGIN}/api/auth/oauth/exchange`, {
      method: 'POST',
      headers: { 'x-jba-client': 'native', 'content-type': 'application/json' },
      body: JSON.stringify(body),
    }),
    { ip: '203.0.113.7' },
  )
}

/** The system browser's run: start with the app's redirect, the provider, the callback. */
async function browserRun(t: Awaited<ReturnType<typeof setupOAuth>>, challenge: string) {
  const query = `?redirect=${encodeURIComponent(APP)}&codeChallenge=${challenge}`
  const result = await t.signIn(undefined, query)
  return { result, location: new URL(result.response.headers.get('location')!) }
}

describe('provider sign-in for native apps', () => {
  it('hands the app a one-time code, which the PKCE pair turns into a session token', async () => {
    const t = await setupOAuth({}, native)
    const pkce = await appPkce()
    const { result, location } = await browserRun(t, pkce.challenge)
    expect(result.status).toBe(302)
    expect(`${location.protocol}${location.pathname}`).toBe(APP)
    expect(result.sessionCookie).toBeUndefined() // the browser gets no session
    const code = location.searchParams.get('code')!

    const r = await exchange(t, { code, codeVerifier: pkce.verifier })
    expect(r.status).toBe(200)
    expect(r.headers.getSetCookie()).toEqual([])
    const { sessionToken } = (await r.json()) as { sessionToken: string }
    const session = await t.auth.api.getSession(
      new Headers({ authorization: `Bearer ${sessionToken}` }),
    )
    expect(session).not.toBeNull()
  })

  it('refuses a code without the right verifier, and a code used twice', async () => {
    const t = await setupOAuth({}, native)
    const pkce = await appPkce()
    const { location } = await browserRun(t, pkce.challenge)
    const code = location.searchParams.get('code')!
    // An app that intercepted the redirect has the code but not the verifier.
    expect((await exchange(t, { code, codeVerifier: randomToken(32) })).status).toBe(400)
    // The failed try spent the code.
    expect((await exchange(t, { code, codeVerifier: pkce.verifier })).status).toBe(400)
  })

  it('expires the code after a minute', async () => {
    const t = await setupOAuth({}, native)
    const pkce = await appPkce()
    const { location } = await browserRun(t, pkce.challenge)
    t.clock.advance(61_000)
    const r = await exchange(t, {
      code: location.searchParams.get('code')!,
      codeVerifier: pkce.verifier,
    })
    expect(r.status).toBe(400)
  })

  it('answers a two-step challenge instead of a token when the user turned it on', async () => {
    const t = await setupOAuth({}, native)
    // The provider user signs in once on the web, then turns two-step on.
    const first = await t.signIn()
    const { secret } = await enableFor(t, first.sessionCookie!)
    const pkce = await appPkce()
    const { location } = await browserRun(t, pkce.challenge)
    const r = await exchange(t, {
      code: location.searchParams.get('code')!,
      codeVerifier: pkce.verifier,
    })
    const body = (await r.json()) as { twoFactorRequired: boolean; challenge: string }
    expect(body.twoFactorRequired).toBe(true)
    const verified = await t.auth.handler(
      new Request(`${ORIGIN}/api/auth/two-factor/verify`, {
        method: 'POST',
        headers: { 'x-jba-client': 'native', 'content-type': 'application/json' },
        body: JSON.stringify({ challenge: body.challenge, code: await codeFor(t, secret, 1) }),
      }),
      { ip: '203.0.113.7' },
    )
    expect(((await verified.json()) as { sessionToken?: string }).sessionToken).toBeTruthy()
  })

  it('sends a failure back to the app, not to the web error page', async () => {
    const t = await setupOAuth({}, native)
    const pkce = await appPkce()
    const started = await t.start(`?redirect=${encodeURIComponent(APP)}&codeChallenge=${pkce.challenge}`)
    const authorized = t.mock.authorize(started.location!)
    const r = await t.callback(
      { error: 'access_denied', state: authorized.state, iss: authorized.iss },
      started.flowCookie,
    )
    const location = new URL(r.response.headers.get('location')!)
    expect(`${location.protocol}${location.pathname}`).toBe(APP)
    expect(location.searchParams.get('error')).toBe('OAUTH_PROVIDER_ERROR')
  })

  it('refuses a redirect that is not on the list, a malformed challenge, and linking', async () => {
    const t = await setupOAuth({}, native)
    const { challenge } = await appPkce()
    const evil = await t.start(`?redirect=${encodeURIComponent('evil.app:/x')}&codeChallenge=${challenge}`)
    expect(evil.status).toBe(400)
    const bad = await t.start(`?redirect=${encodeURIComponent(APP)}&codeChallenge=short`)
    expect(bad.status).toBe(400)
    const missing = await t.start(`?redirect=${encodeURIComponent(APP)}`)
    expect(missing.status).toBe(400)
    const link = await t.start(
      `?intent=link&redirect=${encodeURIComponent(APP)}&codeChallenge=${challenge}`,
    )
    expect(link.status).toBe(400)
  })

  it('is off unless native is enabled', async () => {
    const t = await setupOAuth()
    const { challenge } = await appPkce()
    const r = await t.start(`?redirect=${encodeURIComponent(APP)}&codeChallenge=${challenge}`)
    expect(r.status).toBe(400)
    expect((await exchange(t, { code: 'x', codeVerifier: 'y' })).status).toBe(404)
  })
})

describe('native.redirects', () => {
  const base = (redirects: string[]) => () =>
    setup({ native: { enabled: true, redirects } } as never)

  it('takes app schemes, https links and loopback http', () => {
    expect(base(['com.example.app:/auth', 'https://app.example.com/auth', 'http://127.0.0.1:8765/cb'])).not.toThrow()
  })

  it('refuses script schemes, plain http, and query or fragment parts', () => {
    for (const bad of ['javascript:alert(1)', 'data:text/html,x', 'http://example.com/cb', `${APP}?a=1`, `${APP}#x`]) {
      expect(base([bad]), bad).toThrow(ConfigError)
    }
  })
})
