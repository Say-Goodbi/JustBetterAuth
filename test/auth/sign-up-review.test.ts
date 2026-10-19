import { describe, expect, it } from 'vitest'
import { GOOD_PASSWORD, setup } from './helpers'

const body = { email: 'ada@example.com', password: GOOD_PASSWORD }

describe('sign-up: review fixes', () => {
  it('rejects control characters in the name before looking the address up (no enumeration oracle)', async () => {
    const t = setup()
    const fresh = await t.call('POST', '/sign-up/email', { body: { ...body, name: 'a\u0000b' } })
    await t.call('POST', '/sign-up/email', { body })
    const taken = await t.call('POST', '/sign-up/email', { body: { ...body, name: 'a\u0000b' } })
    expect(fresh.status).toBe(400)
    expect(taken.status).toBe(400)
    expect(taken.json).toEqual(fresh.json)
  })

  it('stops mailing the owner of a registered address after 3 sign-ups an hour, with the same answer', async () => {
    const t = setup()
    await t.call('POST', '/sign-up/email', { body })
    const answers = []
    for (let i = 0; i < 6; i++) {
      answers.push(await t.call('POST', '/sign-up/email', { body, ip: `198.51.100.${i + 1}` }))
    }
    expect(answers.map((a) => a.status)).toEqual([200, 200, 200, 200, 200, 200])
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(t.mails.filter((m) => m.type === 'signup_existing_account')).toHaveLength(2)
    expect(t.mails.filter((m) => m.type === 'verify_email')).toHaveLength(1)
  })

  it('does not wait for the user.created hook', async () => {
    const t = setup({ hooks: { 'user.created': () => new Promise<void>(() => {}) } })
    const result = await Promise.race([
      t.call('POST', '/sign-up/email', { body }).then(() => 'answered'),
      new Promise((resolve) => setTimeout(() => resolve('hung'), 500)),
    ])
    expect(result).toBe('answered')
  })
})
