import { describe, expect, it } from 'vitest'
import { GOOD_PASSWORD, ORIGIN, setup } from './helpers'
import { codeFor, enableFor, signedIn as browserSignedIn } from './two-factor-helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

/** A signed-in user; returns the raw session token a native app would hold. */
async function signedIn(native: boolean) {
  const t = setup(native ? { native: { enabled: true } } : {})
  await t.signUpVerified()
  const r = await t.call('POST', '/sign-in/email', { body: creds })
  const cookie = t.cookieOf(r.response)
  return { t, cookie, token: cookie.split('=')[1]! }
}

/** A request as a native app sends it: no Origin, no cookie, no Sec-Fetch-* headers. */
function nativeRequest(method: string, path: string, headers: Record<string, string>) {
  return new Request(`${ORIGIN}/api/auth${path}`, { method, headers })
}

describe('bearer session tokens (native.enabled)', () => {
  it('reads the session from Authorization: Bearer', async () => {
    const { t, token } = await signedIn(true)
    const r = await t.auth.handler(
      nativeRequest('GET', '/session', { authorization: `Bearer ${token}` }),
      { ip: '203.0.113.7' },
    )
    expect(r.status).toBe(200)
    expect(((await r.json()) as { user: { email: string } }).user.email).toBe('ada@example.com')
  })

  it('needs no Origin on a bearer request: browsers never attach that header themselves', async () => {
    const { t, token } = await signedIn(true)
    const r = await t.auth.handler(
      nativeRequest('POST', '/sign-out', { authorization: `Bearer ${token}` }),
      { ip: '203.0.113.7' },
    )
    expect(r.status).toBe(200)
    const after = await t.auth.handler(
      nativeRequest('GET', '/session', { authorization: `Bearer ${token}` }),
      { ip: '203.0.113.7' },
    )
    expect(await after.text()).toBe('null')
  })

  it('ignores the cookie on a bearer request', async () => {
    const { t, cookie } = await signedIn(true)
    const r = await t.call('GET', '/session', {
      cookie,
      headers: { authorization: 'Bearer not-a-session' },
    })
    expect(r.json).toBeNull()
  })

  it('serves auth.api.getSession for the app’s own routes', async () => {
    const { t, token } = await signedIn(true)
    const session = await t.auth.api.getSession(new Headers({ authorization: `Bearer ${token}` }))
    expect(session?.user.email).toBe('ada@example.com')
  })

  it('is off by default: the bearer header is ignored and the origin check stays', async () => {
    const { t, token } = await signedIn(false)
    const get = await t.auth.handler(
      nativeRequest('GET', '/session', { authorization: `Bearer ${token}` }),
      { ip: '203.0.113.7' },
    )
    expect(await get.text()).toBe('null')
    const post = await t.auth.handler(
      nativeRequest('POST', '/sign-out', { authorization: `Bearer ${token}` }),
      { ip: '203.0.113.7' },
    )
    expect(post.status).toBe(403)
  })
})

async function signedInWith2fa(t: ReturnType<typeof setup>) {
  const { cookie } = await browserSignedIn(t)
  return enableFor(t, cookie)
}

describe('session token in the body for native clients (x-jba-client: native)', () => {
  const NATIVE = { 'x-jba-client': 'native', 'content-type': 'application/json' }

  function post(t: ReturnType<typeof setup>, path: string, body: unknown, headers = {}) {
    return t.auth.handler(
      new Request(`${ORIGIN}/api/auth${path}`, {
        method: 'POST',
        headers: { ...NATIVE, ...headers },
        body: JSON.stringify(body),
      }),
      { ip: '203.0.113.7' },
    )
  }

  it('signs in without Origin and answers the token in the body, with no cookie', async () => {
    const t = setup({ native: { enabled: true } })
    await t.signUpVerified()
    const r = await post(t, '/sign-in/email', creds)
    expect(r.status).toBe(200)
    expect(r.headers.getSetCookie()).toEqual([])
    const { sessionToken, user } = (await r.json()) as { sessionToken: string; user: { email: string } }
    expect(user.email).toBe('ada@example.com')
    const session = await t.auth.api.getSession(
      new Headers({ authorization: `Bearer ${sessionToken}` }),
    )
    expect(session?.user.email).toBe('ada@example.com')
  })

  it('answers the rotated token after a password change; the old one stops working', async () => {
    const t = setup({ native: { enabled: true } })
    await t.signUpVerified()
    const { sessionToken: old } = (await (await post(t, '/sign-in/email', creds)).json()) as {
      sessionToken: string
    }
    const r = await post(
      t,
      '/password/change',
      { currentPassword: GOOD_PASSWORD, newPassword: `${GOOD_PASSWORD}!` },
      { authorization: `Bearer ${old}` },
    )
    expect(r.status).toBe(200)
    const { sessionToken } = (await r.json()) as { sessionToken: string }
    expect(sessionToken).not.toBe(old)
    const bearer = (token: string) => new Headers({ authorization: `Bearer ${token}` })
    expect(await t.auth.api.getSession(bearer(old))).toBeNull()
    expect(await t.auth.api.getSession(bearer(sessionToken))).not.toBeNull()
  })

  it('answers the token after the second step', async () => {
    const t = setup({ native: { enabled: true } })
    const { secret } = await signedInWith2fa(t)
    const challenge = (await (await post(t, '/sign-in/email', creds)).json()) as {
      challenge: string
    }
    const r = await post(t, '/two-factor/verify', {
      challenge: challenge.challenge,
      code: await codeFor(t, secret, 1),
    })
    expect(r.status).toBe(200)
    expect(r.headers.getSetCookie()).toEqual([])
    expect(((await r.json()) as { sessionToken?: string }).sessionToken).toBeTruthy()
  })

  it('never puts the token in the body for a browser', async () => {
    const t = setup({ native: { enabled: true } })
    await t.signUpVerified()
    const r = await t.call('POST', '/sign-in/email', { body: creds })
    expect(r.json.sessionToken).toBeUndefined()
    expect(r.response.headers.getSetCookie()).toHaveLength(1)
  })

  it('is off by default: the header changes nothing and the origin check stays', async () => {
    const t = setup()
    await t.signUpVerified()
    expect((await post(t, '/sign-in/email', creds)).status).toBe(403)
  })
})
