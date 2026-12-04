import { describe, expect, it } from 'vitest'
import { lazyHasher } from '../../src/auth/deps'
import { createPasswordVerifier, type PasswordHasher } from '../../src/password/hasher'
import { StorageError } from '../../src/storage/types'
import { SIGN_IN_IP_RULE } from '../../src/auth/routes/sign-in'
import { GOOD_PASSWORD, setup } from './helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

describe('verifying an email address', () => {
  it('keeps the token usable when marking the user verified fails, and burns nothing', async () => {
    const t = setup()
    await t.call('POST', '/sign-up/email', { body: creds })
    await t.mailed()
    const token = new URL(t.mails[0]!.url!).searchParams.get('token')!

    const original = t.storage.users.update
    t.storage.users.update = async () => {
      throw new StorageError('unavailable', 'blip')
    }
    expect((await t.call('POST', '/email/verify', { body: { token } })).status).toBe(500)

    t.storage.users.update = original
    expect((await t.call('POST', '/email/verify', { body: { token } })).status).toBe(200)
    expect((await t.storage.users.byEmail('ada@example.com'))!.emailVerifiedAt).not.toBeNull()
  })
})

describe('signing out', () => {
  it('revokes the session even when the user would not be treated as signed in (second factor pending)', async () => {
    const t = setup()
    const user = await t.signUpVerified()
    const { response } = await t.call('POST', '/sign-in/email', { body: creds })
    const cookie = t.cookieOf(response)
    await t.storage.users.update(user.id, { twoFactorEnabled: true })
    const [session] = await t.storage.sessions.listByUser(user.id)
    await t.storage.sessions.update(session!.id, { mfaVerifiedAt: null })

    await t.call('POST', '/sign-out', { cookie })
    expect(await t.storage.sessions.listByUser(user.id)).toEqual([])
  })
})

describe('client address', () => {
  it('warns once when the caller gave no usable address, since all clients then share one bucket', async () => {
    const t = setup()
    const send = () =>
      t.auth.handler(
        new Request('http://localhost:8080/api/auth/session', {
          headers: { origin: 'http://localhost:8080' },
        }),
      )
    await send()
    await send()
    expect(t.logs.filter((l) => l.event === 'client_ip.unavailable')).toHaveLength(1)
    await t.call('GET', '/session') // a proper address does not warn again
    expect(t.logs.filter((l) => l.event === 'client_ip.unavailable')).toHaveLength(1)
  })
})

describe('client address behind a proxy', () => {
  const proxied = { 'x-forwarded-for': '198.51.100.9, 10.0.0.2' }
  const warnings = (t: ReturnType<typeof setup>) =>
    t.logs.filter((l) => l.event === 'client_ip.proxy_header_ignored')

  it('warns once when a proxy header arrives and ipHeader is not set, and still ignores it', async () => {
    const t = setup()
    await t.call('GET', '/session', { headers: proxied, ip: '10.0.0.2' })
    await t.call('GET', '/session', { headers: { forwarded: 'for=198.51.100.9' }, ip: '10.0.0.2' })
    expect(warnings(t)).toHaveLength(1)
    expect(warnings(t)[0]!.fields).toMatchObject({ header: 'x-forwarded-for' })

    // The header is not trusted: every caller still shares the proxy's bucket.
    const bad = { email: 'ada@example.com', password: 'wrong password!' }
    for (let i = 0; i < SIGN_IN_IP_RULE.limit; i++)
      await t.call('POST', '/sign-in/email', {
        body: { ...bad, email: `u${i}@example.com` },
        headers: { 'x-forwarded-for': `203.0.113.${i}` },
        ip: '10.0.0.2',
      })
    const next = await t.call('POST', '/sign-in/email', {
      body: bad,
      headers: { 'x-forwarded-for': '203.0.113.99' },
      ip: '10.0.0.2',
    })
    expect(next.status).toBe(429)
  })

  it('does not warn when ipHeader is configured, or when no proxy header is sent', async () => {
    const configured = setup({ ipHeader: { name: 'x-forwarded-for', trustedProxies: 1 } })
    await configured.call('GET', '/session', { headers: proxied })
    expect(warnings(configured)).toHaveLength(0)

    const direct = setup()
    await direct.call('GET', '/session')
    expect(warnings(direct)).toHaveLength(0)
  })
})

describe('lazy loading', () => {
  const working: PasswordHasher = {
    hash: async (p) => `h$${p}`,
    verify: async (h, p) => h === `h$${p}`,
    needsRehash: () => false,
  }

  it('retries loading the hasher after a failed load instead of failing until restart', async () => {
    let attempts = 0
    const hasher = lazyHasher(async () => {
      attempts++
      if (attempts === 1) throw new Error('module not found')
      return working
    })
    await expect(hasher.hash('x')).rejects.toThrow('module not found')
    expect(await hasher.hash('x')).toBe('h$x')
  })

  it('retries the dummy hash used for unknown users after a failure', async () => {
    let calls = 0
    const flaky: PasswordHasher = {
      ...working,
      hash: async (p) => {
        calls++
        if (calls === 1) throw new Error('boom')
        return `h$${p}`
      },
    }
    const verifier = createPasswordVerifier(flaky, { minLength: 10, maxLength: 128 })
    await expect(verifier.verify(null, 'whatever-password')).rejects.toThrow('boom')
    expect(await verifier.verify(null, 'whatever-password')).toBe(false)
  })
})
