import { describe, expect, it } from 'vitest'
import { GOOD_PASSWORD, setup } from './helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

async function pending() {
  const t = setup()
  await t.call('POST', '/sign-up/email', { body: creds })
  await t.mailed()
  const token = new URL(t.mails[0]!.url!).searchParams.get('token')!
  return { t, token }
}

describe('POST /email/verify', () => {
  it('verifies the address once', async () => {
    const { t, token } = await pending()
    const ok = await t.call('POST', '/email/verify', { body: { token } })
    expect(ok.json).toEqual({ status: 'verified' })
    expect((await t.storage.users.byEmail('ada@example.com'))!.emailVerifiedAt).toEqual(
      t.clock.now(),
    )

    const again = await t.call('POST', '/email/verify', { body: { token } })
    expect(again.status).toBe(400)
    expect(again.json.error.code).toBe('TOKEN_INVALID')
  })

  it('lets only one of two concurrent requests use the token', async () => {
    const { t, token } = await pending()
    const results = await Promise.all([
      t.call('POST', '/email/verify', { body: { token } }),
      t.call('POST', '/email/verify', { body: { token } }),
    ])
    expect(results.map((r) => r.status).sort()).toEqual([200, 400])
  })

  it('rejects an expired token and an unknown token', async () => {
    const { t, token } = await pending()
    t.clock.advance(24 * 3600 * 1000 + 1000)
    expect((await t.call('POST', '/email/verify', { body: { token } })).json.error.code).toBe(
      'TOKEN_INVALID',
    )
    expect(
      (await t.call('POST', '/email/verify', { body: { token: 'nope' } })).json.error.code,
    ).toBe('TOKEN_INVALID')
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    expect(user.emailVerifiedAt).toBeNull()
  })

  it('rejects bodies without a usable token', async () => {
    const t = setup()
    for (const body of [{}, { token: '' }, { token: 'x'.repeat(201) }, { token: 5 }]) {
      expect((await t.call('POST', '/email/verify', { body })).json.error.code).toBe(
        'VALIDATION_ERROR',
      )
    }
  })

  it('limits attempts per client address', async () => {
    const t = setup()
    for (let i = 0; i < 20; i++) await t.call('POST', '/email/verify', { body: { token: 'guess' } })
    expect((await t.call('POST', '/email/verify', { body: { token: 'guess' } })).status).toBe(429)
  })
})

describe('POST /email/send-verification', () => {
  it('sends a fresh link to an unverified address and invalidates the previous one', async () => {
    const { t, token: first } = await pending()
    const r = await t.call('POST', '/email/send-verification', {
      body: { email: 'ADA@example.com' },
    })
    expect(r.json).toEqual({ status: 'verification_sent' })
    await t.mailed(2)
    const second = new URL(t.mails[1]!.url!).searchParams.get('token')!
    expect(second).not.toBe(first)
    expect((await t.call('POST', '/email/verify', { body: { token: first } })).status).toBe(400)
    expect((await t.call('POST', '/email/verify', { body: { token: second } })).status).toBe(200)
  })

  it('answers the same, and sends nothing, for unknown and already verified addresses', async () => {
    const t = setup()
    await t.signUpVerified()
    t.mails.length = 0
    const known = await t.call('POST', '/email/send-verification', {
      body: { email: 'ada@example.com' },
    })
    const unknown = await t.call('POST', '/email/send-verification', {
      body: { email: 'nobody@example.com' },
    })
    expect(unknown.status).toBe(known.status)
    expect(unknown.json).toEqual(known.json)
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(t.mails).toEqual([])
  })

  it('limits sends per address (3 per hour) whatever the client address', async () => {
    const t = setup()
    for (let i = 0; i < 3; i++) {
      expect(
        (
          await t.call('POST', '/email/send-verification', {
            body: { email: 'ada@example.com' },
            ip: `198.51.100.${i + 1}`,
          })
        ).status,
      ).toBe(200)
    }
    const limited = await t.call('POST', '/email/send-verification', {
      body: { email: 'ada@example.com' },
      ip: '198.51.100.50',
    })
    expect(limited.status).toBe(429)
  })
})
