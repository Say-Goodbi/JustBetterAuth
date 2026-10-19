import { describe, expect, it } from 'vitest'
import { makeTwoFactor, uniqueHash } from '../../src/testing'
import { setupOAuth } from './oauth-helpers'

describe('takeover guard and two-factor', () => {
  it('removes an enrollment and the backup codes the squatter set up, and turns the flag off', async () => {
    const t = await setupOAuth()
    await t.call('POST', '/sign-up/email', {
      body: { email: 'ada@example.com', password: 'a long enough passphrase' },
    })
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    await t.storage.twoFactor.upsert(makeTwoFactor(user.id, { confirmedAt: t.clock.now() }))
    await t.storage.backupCodes.replaceAll(user.id, [uniqueHash(), uniqueHash()])
    await t.storage.users.update(user.id, { twoFactorEnabled: true })

    await t.signIn({ sub: 'g-1', email: 'ada@example.com', name: 'Ada' })

    expect(await t.storage.twoFactor.get(user.id)).toBeNull()
    expect(await t.storage.backupCodes.countRemaining(user.id)).toBe(0)
    expect((await t.storage.users.byId(user.id))!.twoFactorEnabled).toBe(false)
  })
})
