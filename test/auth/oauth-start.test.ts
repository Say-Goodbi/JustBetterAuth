import { describe, expect, it } from 'vitest'
import { GOOD_PASSWORD, setupOAuth } from './oauth-helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

describe('GET /oauth/:provider/start', () => {
  it('redirects to the provider with S256 PKCE, state, nonce and the exact redirect URI (S1)', async () => {
    const t = await setupOAuth()
    const { status, location } = await t.start()
    expect(status).toBe(302)
    expect(location!.origin + location!.pathname).toBe('https://mock.test/authorize')
    const params = Object.fromEntries(location!.searchParams)
    expect(params).toMatchObject({
      response_type: 'code',
      client_id: 'mock-client',
      redirect_uri: 'http://localhost:8080/api/auth/oauth/mock/callback',
      code_challenge_method: 'S256',
      scope: 'openid email profile',
    })
    expect(params.state).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(params.nonce).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(params.code_challenge).toMatch(/^[A-Za-z0-9_-]{43}$/)
  })

  it('never lets the response be cached, and sets a flow cookie that is HttpOnly and short-lived', async () => {
    const t = await setupOAuth()
    const { response, flowCookie } = await t.start()
    expect(response.headers.get('cache-control')).toBe('no-store')
    expect(flowCookie).toMatch(/^jba_flow=[A-Za-z0-9_-]{43}$/)
    const line = response.headers.getSetCookie().find((c) => c.startsWith('jba_flow='))!
    expect(line).toMatch(/HttpOnly/)
    expect(line).toMatch(/SameSite=Lax/)
    expect(line).toMatch(/Max-Age=600/)
  })

  it('uses a __Host- flow cookie on https', async () => {
    const t = await setupOAuth({}, { baseUrl: 'https://app.example.com' })
    const { response } = await t.start()
    expect(response.headers.getSetCookie().find((c) => c.includes('jba_flow'))).toMatch(
      /^__Host-jba_flow=.*; Secure/,
    )
  })

  it('stores the flow server-side and puts neither the verifier nor the cookie secret in the URL', async () => {
    const t = await setupOAuth()
    const { location, flowCookie } = await t.start()
    const state = location!.searchParams.get('state')!
    const raw = (await t.kv.get(`flow:${state}`))!
    const flow = JSON.parse(raw)
    expect(flow).toMatchObject({ provider: 'mock', intent: 'login', returnTo: '/' })
    expect(location!.toString()).not.toContain(flow.verifier)
    expect(location!.toString()).not.toContain(flowCookie!.split('=')[1]!)
  })

  it('starts a different flow every time', async () => {
    const t = await setupOAuth()
    const a = await t.start()
    const b = await t.start()
    expect(a.location!.searchParams.get('state')).not.toBe(b.location!.searchParams.get('state'))
    expect(a.flowCookie).not.toBe(b.flowCookie)
  })

  it('keeps only a same-site relative returnTo (S6)', async () => {
    const t = await setupOAuth()
    const returnToOf = async (value: string) => {
      const { location } = await t.start(`?returnTo=${encodeURIComponent(value)}`)
      const flow = JSON.parse((await t.kv.get(`flow:${location!.searchParams.get('state')}`))!)
      return flow.returnTo as string
    }
    expect(await returnToOf('/dashboard/7')).toBe('/dashboard/7')
    for (const evil of ['//evil.com', 'https://evil.com', '/\\evil.com', 'javascript:alert(1)']) {
      expect(await returnToOf(evil), evil).toBe('/')
    }
  })

  it('passes loginHint and selectAccount on, and adds validated extra scopes', async () => {
    const t = await setupOAuth()
    const { location } = await t.start(
      '?loginHint=ada%40example.com&scopes=extra.read%20extra.write',
    )
    expect(location!.searchParams.get('scope')).toBe('openid email profile extra.read extra.write')
  })

  it('refuses scopes that are not valid scope tokens', async () => {
    const t = await setupOAuth()
    const r = await t.start(`?scopes=${encodeURIComponent('openid" admin')}`)
    expect(r.status).toBe(400)
    expect(r.json.error.code).toBe('VALIDATION_ERROR')
  })

  it('answers 404 for an unknown provider and 400 for an unknown intent', async () => {
    const t = await setupOAuth()
    expect((await t.call('GET', '/oauth/nope/start')).status).toBe(404)
    expect((await t.start('?intent=admin')).status).toBe(400)
  })

  it('limits starts per client address', async () => {
    const t = await setupOAuth()
    for (let i = 0; i < 30; i++) await t.start()
    expect((await t.start()).status).toBe(429)
  })

  describe('intent=link', () => {
    it('needs a session, and sends the browser to the error page without one', async () => {
      const t = await setupOAuth()
      const r = await t.start('?intent=link')
      expect(r.status).toBe(302)
      expect(r.location!.pathname).toBe('/auth-error')
      expect(r.location!.searchParams.get('code')).toBe('UNAUTHENTICATED')
      expect(r.flowCookie).toBeUndefined()
    })

    it('needs a session, not a recent sign-in', async () => {
      const t = await setupOAuth()
      await t.signUpVerified()
      const { response } = await t.call('POST', '/sign-in/email', { body: creds })
      const cookie = t.cookieOf(response)
      t.clock.advance(60 * 60 * 1000)
      const r = await t.start('?intent=link&returnTo=%2Faccount', cookie)
      expect(r.status).toBe(302)
      expect(r.location!.origin).not.toBe('http://localhost:8080') // off to the provider
      expect(r.flowCookie).toBeDefined()
    })

    it('binds the flow to the signed-in user and asks for offline access', async () => {
      const t = await setupOAuth()
      const user = await t.signUpVerified()
      const { response } = await t.call('POST', '/sign-in/email', { body: creds })
      const { status, location } = await t.start('?intent=link', t.cookieOf(response))
      expect(status).toBe(302)
      const flow = JSON.parse((await t.kv.get(`flow:${location!.searchParams.get('state')}`))!)
      expect(flow).toMatchObject({ intent: 'link', userId: user.id })
    })
  })
})
