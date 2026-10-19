import { describe, expect, it } from 'vitest'
import { lazyHasher } from '../../src/auth/deps'
import { createPasswordVerifier, type PasswordHasher } from '../../src/password/hasher'
import { StorageError } from '../../src/storage/types'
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
