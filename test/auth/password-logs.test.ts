import { describe, expect, it } from 'vitest'
import { GOOD_PASSWORD, setup } from './helpers'

const NEW_PASSWORD = 'a brand new passphrase'
const WRONG_PASSWORD = 'not the right passphrase'

describe('password flows and the logs (S10)', () => {
  it('log no password over sign-up, failed and limited sign-ins, reset and change, with everything around failing', async () => {
    const t = setup({
      // Every side channel fails, so the flows log as much as they can.
      fetch: (async () => Response.error()) as never,
      emailPassword: { breachedPasswordCheck: 'hibp' },
      sendEmail: async () => {
        throw new Error('smtp down')
      },
      hooks: {
        'user.created': async () => {
          throw new Error('hook exploded')
        },
      },
    })
    const email = 'ada@example.com'
    await t.call('POST', '/sign-up/email', { body: { email, password: GOOD_PASSWORD } })
    const user = (await t.storage.users.byEmail(email))!
    await t.storage.users.update(user.id, { emailVerifiedAt: t.clock.now() })

    const signedIn = await t.call('POST', '/sign-in/email', {
      body: { email, password: GOOD_PASSWORD },
      ip: '198.51.100.9',
    })
    const cookie = t.cookieOf(signedIn.response)
    for (let i = 0; i < 7; i++) {
      await t.call('POST', '/sign-in/email', { body: { email, password: WRONG_PASSWORD } })
    }
    await t.call('POST', '/password/change', {
      body: { currentPassword: WRONG_PASSWORD, newPassword: NEW_PASSWORD },
      cookie,
    })
    await t.call('POST', '/password/change', {
      body: { currentPassword: GOOD_PASSWORD, newPassword: NEW_PASSWORD },
      cookie,
    })
    await t.call('POST', '/password/forgot', { body: { email } })
    await t.call('POST', '/password/reset', {
      body: { token: 'made-up', newPassword: WRONG_PASSWORD },
    })

    expect(t.logs.length).toBeGreaterThan(3)
    const logged = JSON.stringify(t.logs)
    for (const password of [GOOD_PASSWORD, NEW_PASSWORD, WRONG_PASSWORD]) {
      expect(logged).not.toContain(password)
    }
  })
})
