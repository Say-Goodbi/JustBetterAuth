import { describe, expect, it } from 'vitest'
import { setup } from './helpers'

describe('default password hasher', () => {
  it('is argon2id with the documented parameters, and signs in', async () => {
    const t = setup({ emailPassword: { hasher: undefined as never } })
    const up = await t.call('POST', '/sign-up/email', {
      body: { email: 'grace@example.com', password: 'a long enough passphrase' },
    })
    expect(up.status).toBe(200)
    const user = (await t.storage.users.byEmail('grace@example.com'))!
    expect(user.passwordHash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/)
    await t.storage.users.update(user.id, { emailVerifiedAt: t.clock.now() })

    const wrong = await t.call('POST', '/sign-in/email', {
      body: { email: 'grace@example.com', password: 'another passphrase!' },
    })
    expect(wrong.status).toBe(401)
    const ok = await t.call('POST', '/sign-in/email', {
      body: { email: 'grace@example.com', password: 'a long enough passphrase' },
    })
    expect(ok.status).toBe(200)
  })
})
