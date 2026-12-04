import { describe, expect, it } from 'vitest'
import { GOOD_PASSWORD, ORIGIN, setup } from './helpers'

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
