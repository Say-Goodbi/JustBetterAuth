import { describe, expect, it } from 'vitest'
import { GOOD_PASSWORD, setup } from './helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

async function twoSessions(overrides: Parameters<typeof setup>[0] = {}) {
  const t = setup(overrides)
  const user = await t.signUpVerified()
  const a = await t.call('POST', '/sign-in/email', {
    body: creds,
    headers: { 'user-agent': 'Browser A' },
  })
  const b = await t.call('POST', '/sign-in/email', {
    body: creds,
    headers: { 'user-agent': 'Browser B' },
    ip: '198.51.100.2',
  })
  return { t, user, a: t.cookieOf(a.response), b: t.cookieOf(b.response) }
}

describe('GET /sessions', () => {
  it("lists the user's sessions, marks the current one, and shows no token material", async () => {
    const { t, a } = await twoSessions()
    const r = await t.call('GET', '/sessions', { cookie: a })
    expect(r.status).toBe(200)
    expect(r.json.sessions).toHaveLength(2)
    expect(r.json.sessions.filter((s: { current: boolean }) => s.current)).toHaveLength(1)
    expect(r.json.sessions.find((s: { current: boolean }) => s.current).userAgent).toBe('Browser A')
    expect(r.text).not.toContain('tokenHash')
    expect(r.text).not.toContain(a.split('=')[1]!)
  })

  it("does not list other users' sessions", async () => {
    const { t, a } = await twoSessions()
    await t.signUpVerified('grace@example.com')
    await t.call('POST', '/sign-in/email', {
      body: { email: 'grace@example.com', password: GOOD_PASSWORD },
      ip: '198.51.100.7',
    })
    expect((await t.call('GET', '/sessions', { cookie: a })).json.sessions).toHaveLength(2)
  })

  it('needs a session', async () => {
    const t = setup()
    expect((await t.call('GET', '/sessions')).status).toBe(401)
  })
})

describe('DELETE /sessions/:id', () => {
  it('ends another session of the user', async () => {
    const { t, a, b } = await twoSessions()
    const listed = (await t.call('GET', '/sessions', { cookie: a })).json.sessions
    const target = listed.find((s: { current: boolean }) => !s.current)
    const r = await t.call('DELETE', `/sessions/${target.id}`, { cookie: a })
    expect(r.json).toEqual({ status: 'revoked' })
    expect((await t.call('GET', '/session', { cookie: b })).json).toBeNull()
    expect((await t.call('GET', '/session', { cookie: a })).json).not.toBeNull()
  })

  it('clears the cookie when the current session is ended', async () => {
    const { t, a } = await twoSessions()
    const current = (await t.call('GET', '/sessions', { cookie: a })).json.sessions.find(
      (s: { current: boolean }) => s.current,
    )
    const r = await t.call('DELETE', `/sessions/${current.id}`, { cookie: a })
    expect(r.response.headers.getSetCookie()[0]).toMatch(/Max-Age=0/)
    expect((await t.call('GET', '/session', { cookie: a })).json).toBeNull()
  })

  it("answers 404 for another user's session and for ids that do not exist, so ids cannot be probed", async () => {
    const { t, a } = await twoSessions()
    const grace = await t.signUpVerified('grace@example.com')
    await t.call('POST', '/sign-in/email', {
      body: { email: 'grace@example.com', password: GOOD_PASSWORD },
      ip: '198.51.100.7',
    })
    const [theirs] = await t.storage.sessions.listByUser(grace.id)
    for (const id of [theirs!.id, '00000000-0000-4000-8000-000000000000', 'not-a-uuid']) {
      const r = await t.call('DELETE', `/sessions/${id}`, { cookie: a })
      expect(r.status).toBe(404)
    }
    expect(await t.storage.sessions.listByUser(grace.id)).toHaveLength(1)
  })

  it('runs the session.revoked hook', async () => {
    const reasons: string[] = []
    const { t, a } = await twoSessions({
      hooks: { 'session.revoked': (e) => void reasons.push(e.reason) },
    })
    const target = (await t.call('GET', '/sessions', { cookie: a })).json.sessions.find(
      (s: { current: boolean }) => !s.current,
    )
    await t.call('DELETE', `/sessions/${target.id}`, { cookie: a })
    expect(reasons).toEqual(['revoked'])
  })
})

describe('POST /sessions/revoke-others', () => {
  it('ends every session but the current one', async () => {
    const { t, user, a, b } = await twoSessions()
    const r = await t.call('POST', '/sessions/revoke-others', { cookie: a })
    expect(r.json).toEqual({ status: 'revoked', count: 1 })
    expect((await t.call('GET', '/session', { cookie: b })).json).toBeNull()
    expect((await t.call('GET', '/session', { cookie: a })).json).not.toBeNull()
    expect(await t.storage.sessions.listByUser(user.id)).toHaveLength(1)
  })

  it('runs the session.revoked hooks side by side, not one after another', async () => {
    let active = 0
    let most = 0
    const revoked: string[] = []
    const { t, a } = await twoSessions({
      hooks: {
        'session.revoked': async ({ sessionId }) => {
          most = Math.max(most, ++active)
          await new Promise((resolve) => setTimeout(resolve, 5))
          active--
          revoked.push(sessionId)
        },
      },
    })
    await t.call('POST', '/sign-in/email', { body: creds, ip: '198.51.100.3' })
    const r = await t.call('POST', '/sessions/revoke-others', { cookie: a })
    expect(r.json).toEqual({ status: 'revoked', count: 2 })
    expect(revoked).toHaveLength(2)
    expect(most).toBe(2)
  })

  it('needs a session and a same-origin request', async () => {
    const { t, a } = await twoSessions()
    expect((await t.call('POST', '/sessions/revoke-others')).status).toBe(401)
    expect(
      (
        await t.call('POST', '/sessions/revoke-others', {
          cookie: a,
          headers: { origin: 'https://evil.example' },
        })
      ).status,
    ).toBe(403)
  })
})
