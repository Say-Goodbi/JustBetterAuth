import { describe, expect, it } from 'vitest'
import { randomToken } from '../../src/crypto/random'
import { challengeFor } from '../../src/oauth/pkce'
import { GOOD_PASSWORD, ORIGIN } from './helpers'
import { setupOAuth } from './oauth-helpers'

const APP = 'com.example.app:/auth'
const native = { native: { enabled: true, redirects: [APP] } }
type T = Awaited<ReturnType<typeof setupOAuth>>

function nativeCall(t: T, method: string, path: string, body?: unknown, token?: string) {
  return t.auth.handler(
    new Request(`${ORIGIN}/api/auth${path}`, {
      method,
      headers: {
        'x-jba-client': 'native',
        'content-type': 'application/json',
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }),
    { ip: '203.0.113.7' },
  )
}

/** A password user signed in from the app: their bearer token. */
async function appUser(t: T, email = 'ada@example.com') {
  const user = await t.signUpVerified(email)
  const r = await nativeCall(t, 'POST', '/sign-in/email', { email, password: GOOD_PASSWORD })
  return { user, token: ((await r.json()) as { sessionToken: string }).sessionToken }
}

async function appPkce() {
  const verifier = randomToken(32)
  return { verifier, challenge: await challengeFor(verifier) }
}

/** The app asks for a link start URL with its bearer token. */
async function linkStart(t: T, token: string | undefined, body: Record<string, unknown>) {
  return nativeCall(t, 'POST', `/oauth/${t.mock.provider.id}/native-link`, body, token)
}

/** Whoever holds the start URL opens it in a browser and finishes at the provider as `sub`. */
async function runInBrowser(t: T, url: string, sub = 'gh-1') {
  const started = await t.call('GET', url.slice(`${ORIGIN}/api/auth`.length))
  const authorized = t.mock.authorize(new URL(started.response.headers.get('location')!), {
    sub,
    email: `${sub}@provider.example`,
    name: sub,
  })
  const flowCookie = started.response.headers.getSetCookie()[0]!.split(';')[0]!
  const done = await t.callback(
    { code: authorized.code, state: authorized.state, iss: authorized.iss },
    flowCookie,
  )
  return new URL(done.response.headers.get('location')!)
}

describe('linking an account from a native app', () => {
  it('links only once the app exchanges the code with its verifier and session', async () => {
    const t = await setupOAuth({}, native)
    const { user, token } = await appUser(t)
    const pkce = await appPkce()
    const started = await linkStart(t, token, { redirect: APP, codeChallenge: pkce.challenge })
    expect(started.status).toBe(200)
    const { url } = (await started.json()) as { url: string }

    const back = await runInBrowser(t, url)
    expect(`${back.protocol}${back.pathname}`).toBe(APP)
    // Nothing is linked yet: the browser run alone proves nothing about who opened the URL.
    expect(await t.storage.accounts.listByUser(user.id)).toHaveLength(0)

    const r = await nativeCall(
      t,
      'POST',
      '/oauth/exchange',
      { code: back.searchParams.get('code'), codeVerifier: pkce.verifier },
      token,
    )
    expect(r.status).toBe(200)
    const body = (await r.json()) as { account: { provider: string }; sessionToken: string }
    expect(body.account.provider).toBe(t.mock.provider.id)
    expect(body.sessionToken).not.toBe(token) // linking renews the session, as on the web
    const [account] = await t.storage.accounts.listByUser(user.id)
    expect(account!.isLoginIdentity).toBe(false)
    const access = await t.auth.vault.getAccessToken({
      userId: user.id,
      provider: t.mock.provider.id,
    })
    expect(access.token).toBeTruthy()
  })

  it('holds the provider tokens sealed, never in the clear, until the exchange', async () => {
    const t = await setupOAuth({}, native)
    const { token } = await appUser(t)
    const pkce = await appPkce()
    const { url } = (await (
      await linkStart(t, token, { redirect: APP, codeChallenge: pkce.challenge })
    ).json()) as { url: string }
    const back = await runInBrowser(t, url)
    const raw = await t.kv.get(`native-code:${back.searchParams.get('code')}`)
    expect(raw).toBeTruthy()
    expect(raw).not.toMatch(/accessToken|refreshToken|access_token/)
  })

  it('a leaked start URL cannot attach a stranger’s provider account', async () => {
    const t = await setupOAuth({}, native)
    const { user, token } = await appUser(t)
    const pkce = await appPkce()
    const { url } = (await (
      await linkStart(t, token, { redirect: APP, codeChallenge: pkce.challenge })
    ).json()) as { url: string }
    // An attacker opens the URL first and signs in at the provider as themselves.
    const back = await runInBrowser(t, url, 'attacker')
    const code = back.searchParams.get('code')
    // Without the app's verifier and the user's session, the code links nothing.
    expect(
      (await nativeCall(t, 'POST', '/oauth/exchange', { code, codeVerifier: randomToken(32) }))
        .status,
    ).toBe(400)
    expect(await t.storage.accounts.listByUser(user.id)).toHaveLength(0)
    // And the URL was single-use: the app's own browser run is refused.
    const again = await t.call('GET', url.slice(`${ORIGIN}/api/auth`.length))
    expect(again.status).toBe(400)
  })

  it('needs the same user’s session at the exchange', async () => {
    const t = await setupOAuth({}, native)
    const { token } = await appUser(t)
    const other = await appUser(t, 'eve@example.com')
    const pkce = await appPkce()
    const { url } = (await (
      await linkStart(t, token, { redirect: APP, codeChallenge: pkce.challenge })
    ).json()) as { url: string }
    const back = await runInBrowser(t, url)
    const code = back.searchParams.get('code')
    const r = await nativeCall(
      t,
      'POST',
      '/oauth/exchange',
      { code, codeVerifier: pkce.verifier },
      other.token,
    )
    expect(r.status).toBe(400)
  })

  it('refuses a start without a session, with a redirect off the list, or a bad challenge', async () => {
    const t = await setupOAuth({}, native)
    const { token } = await appUser(t)
    const { challenge } = await appPkce()
    expect((await linkStart(t, undefined, { redirect: APP, codeChallenge: challenge })).status).toBe(
      401,
    )
    expect(
      (await linkStart(t, token, { redirect: 'evil.app:/x', codeChallenge: challenge })).status,
    ).toBe(400)
    expect((await linkStart(t, token, { redirect: APP, codeChallenge: 'short' })).status).toBe(400)
  })

  it('does not exist unless native is enabled', async () => {
    const t = await setupOAuth()
    const r = await t.call('POST', `/oauth/${t.mock.provider.id}/native-link`, { body: {} })
    expect(r.status).toBe(404)
  })
})
