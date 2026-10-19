import { describe, expect, it } from 'vitest'
import { StorageError } from '../../src/storage/types'
import { GOOD_PASSWORD, setup } from './helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }
const NEW_PASSWORD = 'a brand new passphrase'

describe('reset races (review fixes)', () => {
  it('lets exactly one of ten concurrent resets win, and keeps its result', async () => {
    const t = setup()
    const user = await t.signUpVerified()
    await t.call('POST', '/sign-in/email', { body: creds })
    t.mails.length = 0
    await t.call('POST', '/password/forgot', { body: { email: creds.email } })
    await t.mailed()
    const token = new URL(t.mails[0]!.url!).searchParams.get('token')!

    const results = await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        t.call('POST', '/password/reset', {
          body: { token, newPassword: NEW_PASSWORD },
          ip: `198.51.100.${i + 1}`,
        }),
      ),
    )
    expect(results.filter((r) => r.status === 200)).toHaveLength(1)
    expect(results.filter((r) => r.status === 400)).toHaveLength(9)
    expect((await t.storage.users.byId(user.id))!.passwordHash).toBe(`fake$${NEW_PASSWORD}`)
    expect(await t.storage.sessions.listByUser(user.id)).toEqual([])
  })
})

describe('password change (review fixes)', () => {
  it('invalidates outstanding reset links', async () => {
    const t = setup()
    await t.signUpVerified()
    t.mails.length = 0
    await t.call('POST', '/password/forgot', { body: { email: creds.email } })
    await t.mailed()
    const token = new URL(t.mails[0]!.url!).searchParams.get('token')!
    const { response } = await t.call('POST', '/sign-in/email', { body: creds })

    await t.call('POST', '/password/change', {
      body: { currentPassword: GOOD_PASSWORD, newPassword: NEW_PASSWORD },
      cookie: t.cookieOf(response),
    })
    const late = await t.call('POST', '/password/reset', {
      body: { token, newPassword: 'attacker chosen passphrase' },
    })
    expect(late.status).toBe(400)
    expect(late.json.error.code).toBe('TOKEN_INVALID')
  })

  it('is all or nothing: if the new session cannot be issued, nothing has changed', async () => {
    const t = setup()
    const user = await t.signUpVerified()
    const first = await t.call('POST', '/sign-in/email', { body: creds })
    await t.call('POST', '/sign-in/email', { body: creds, ip: '198.51.100.2' })
    const cookie = t.cookieOf(first.response)
    await t.mailed()
    t.mails.length = 0

    const create = t.storage.sessions.create
    t.storage.sessions.create = async () => {
      throw new StorageError('unavailable', 'blip')
    }
    const r = await t.call('POST', '/password/change', {
      body: { currentPassword: GOOD_PASSWORD, newPassword: NEW_PASSWORD },
      cookie,
    })
    t.storage.sessions.create = create

    expect(r.status).toBe(500)
    expect((await t.storage.users.byId(user.id))!.passwordHash).toBe(`fake$${GOOD_PASSWORD}`)
    expect(await t.storage.sessions.listByUser(user.id)).toHaveLength(2)
    expect((await t.call('GET', '/session', { cookie })).json).not.toBeNull()
    expect(t.mails).toEqual([])
  })
})
