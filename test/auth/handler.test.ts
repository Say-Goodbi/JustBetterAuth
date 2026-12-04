import { describe, expect, it } from 'vitest'
import { buildDeps } from '../../src/auth/deps'
import { createHandler, type AuthRoute } from '../../src/auth/handler'
import { SIGN_IN_IP_RULE } from '../../src/auth/routes/sign-in'
import { jsonResponse } from '../../src/core/http'
import { StorageError } from '../../src/storage/types'
import { GOOD_PASSWORD, ORIGIN, setup } from './helpers'

interface ApiError {
  error: { code: string }
}
const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

describe('dispatcher', () => {
  it('answers 404 outside the base path and for unknown routes', async () => {
    const t = setup()
    const outside = await t.auth.handler(new Request(`${ORIGIN}/other/session`))
    expect(outside.status).toBe(404)
    expect(((await outside.json()) as ApiError).error.code).toBe('NOT_FOUND')
    expect((await t.call('GET', '/nope')).status).toBe(404)
    expect((await t.auth.handler(new Request(`${ORIGIN}/api/authx/session`))).status).toBe(404)
  })

  it('answers 405 with an Allow header for a known path and another method', async () => {
    const t = setup()
    const r = await t.call('GET', '/sign-in/email')
    expect(r.status).toBe(405)
    expect(r.response.headers.get('allow')).toBe('POST')
  })

  it('rejects state-changing requests from other origins and without any origin', async () => {
    const t = setup()
    await t.signUpVerified()
    const foreign = await t.call('POST', '/sign-in/email', {
      body: creds,
      headers: { origin: 'https://evil.example' },
    })
    expect(foreign.status).toBe(403)
    expect(foreign.json.error.code).toBe('CSRF_ORIGIN_MISMATCH')
    const bare = await t.auth.handler(
      new Request(`${ORIGIN}/api/auth/sign-in/email`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(creds),
      }),
    )
    expect(bare.status).toBe(403)
    const sameSite = await t.auth.handler(
      new Request(`${ORIGIN}/api/auth/sign-in/email`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' },
        body: JSON.stringify(creds),
      }),
    )
    expect(sameSite.status).toBe(200)
  })

  it('requires application/json, and caps the body size', async () => {
    const t = setup()
    const form = await t.call('POST', '/sign-in/email', {
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    })
    expect(form.status).toBe(400)
    const big = await t.call('POST', '/sign-in/email', {
      body: { email: 'a@b.co', password: 'x'.repeat(20_000) },
    })
    expect(big.status).toBe(413)
    expect(big.json.error.code).toBe('PAYLOAD_TOO_LARGE')
  })

  it('turns an unexpected failure into a generic 500 and logs it without leaking', async () => {
    const t = setup()
    t.storage.users.byEmail = async () => {
      throw new Error('connect ECONNREFUSED postgres://user:hunter2@db/app')
    }
    const r = await t.call('POST', '/sign-in/email', { body: creds })
    expect(r.status).toBe(500)
    expect(r.json).toEqual({ error: { code: 'INTERNAL', message: 'Something went wrong.' } })
    expect(t.logs.some((l) => l.event === 'handler.failed')).toBe(true)
  })

  it('reports a value the database refused as a validation error, not an outage', async () => {
    const t = setup()
    t.storage.users.byEmail = async () => {
      throw new StorageError('invalid', 'value rejected')
    }
    const r = await t.call('POST', '/sign-in/email', { body: creds })
    expect(r.status).toBe(400)
    expect(r.json.error.code).toBe('VALIDATION_ERROR')
  })

  it('never lets a forwarded header choose the client address unless configured', async () => {
    const t = setup()
    for (let i = 0; i < SIGN_IN_IP_RULE.limit; i++) {
      await t.call('POST', '/sign-in/email', {
        body: { email: `x${i}@example.com`, password: 'wrong password!' },
        headers: { 'x-forwarded-for': `1.1.1.${i}` },
      })
    }
    const r = await t.call('POST', '/sign-in/email', {
      body: { email: 'x@example.com', password: 'wrong password!' },
      headers: { 'x-forwarded-for': '9.9.9.9' },
    })
    expect(r.status).toBe(429)

    const proxied = setup({ ipHeader: { name: 'X-Forwarded-For', trustedProxies: 1 } })
    for (let i = 0; i < SIGN_IN_IP_RULE.limit; i++) {
      await proxied.call('POST', '/sign-in/email', {
        body: { email: `x${i}@example.com`, password: 'wrong password!' },
        headers: { 'x-forwarded-for': `6.6.6.${i}, 203.0.113.50` },
      })
    }
    const limited = await proxied.call('POST', '/sign-in/email', {
      body: { email: 'x@example.com', password: 'wrong password!' },
      headers: { 'x-forwarded-for': '7.7.7.7, 203.0.113.50' },
    })
    expect(limited.status).toBe(429)
  })
})

describe('route auth levels', () => {
  const routes: AuthRoute[] = [
    {
      method: 'GET',
      path: '/private',
      auth: 'session',
      summary: 'private',
      handler: async () => jsonResponse(200, { ok: true }),
    },
    {
      method: 'POST',
      path: '/sensitive',
      summary: 'sensitive',
      auth: 'fresh',
      handler: async () => jsonResponse(200, { ok: true }),
    },
  ]
  async function withHandler() {
    const t = setup()
    const deps = buildDeps(t.options) // same stores and clock as the real instance
    await t.signUpVerified()
    const { response } = await t.call('POST', '/sign-in/email', { body: creds })
    return { t, deps, handle: createHandler(deps, routes), cookie: t.cookieOf(response) }
  }
  const request = (method: string, path: string, cookie?: string) =>
    new Request(`${ORIGIN}/api/auth${path}`, {
      method,
      headers: { origin: ORIGIN, ...(cookie ? { cookie } : {}) },
    })

  it('answers 401 UNAUTHENTICATED without a session', async () => {
    const { handle } = await withHandler()
    const r = await handle(request('GET', '/private'))
    expect(r.status).toBe(401)
    expect(((await r.json()) as ApiError).error.code).toBe('UNAUTHENTICATED')
  })

  it('lets a session through, and asks a stale one for a recent login on fresh routes', async () => {
    const { t, handle, cookie } = await withHandler()
    expect((await handle(request('GET', '/private', cookie))).status).toBe(200)
    expect((await handle(request('POST', '/sensitive', cookie))).status).toBe(200)
    t.clock.advance(11 * 60 * 1000)
    expect((await handle(request('GET', '/private', cookie))).status).toBe(200)
    const stale = await handle(request('POST', '/sensitive', cookie))
    expect(stale.status).toBe(401)
    expect(((await stale.json()) as ApiError).error.code).toBe('REAUTH_REQUIRED')
  })
})
