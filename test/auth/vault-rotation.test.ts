import { describe, expect, it } from 'vitest'
import { createAuth } from '../../src/auth/create-auth'
import { bytesToBase64 } from '../../src/crypto/encoding'
import { randomBytes } from '../../src/crypto/random'
import { setupOAuth } from './oauth-helpers'

const newKey = () => bytesToBase64(randomBytes(32))

/** Three linked accounts sealed under key 1, then a second instance that has key 2 active. */
async function rotated() {
  const t = await setupOAuth()
  const { user, cookie } = await t.passwordUser()
  let current = cookie
  for (const sub of ['g-1', 'g-2', 'g-3']) current = (await t.link(current, sub)).sessionCookie
  const key1 = Object.values(t.options.vault.keys)[0]!
  const key2 = newKey()
  const rotatedAuth = createAuth({
    ...t.options,
    vault: { keys: { '1': key1, '2': key2 }, activeKeyVersion: 2 },
  })
  return { t, user, key1, key2, rotatedAuth }
}

describe('vault.reencryptAll (key rotation, S9)', () => {
  it('rows sealed under the old key stay readable, and are rewritten under the new one', async () => {
    const { t, user, rotatedAuth } = await rotated()
    const before = await t.storage.accounts.listByUser(user.id)
    expect(before.every((a) => a.encKeyVersion === 1)).toBe(true)
    const [first] = before
    const tokenBefore = (
      await rotatedAuth.vault.getAccessToken({
        userId: user.id,
        provider: 'mock',
        accountId: first!.id,
      })
    ).token

    expect(await rotatedAuth.vault.reencryptAll({ batchSize: 2 })).toEqual({ rewritten: 3 })
    const after = await t.storage.accounts.listByUser(user.id)
    expect(after.every((a) => a.encKeyVersion === 2)).toBe(true)
    expect(after[0]!.accessTokenEnc).not.toEqual(before[0]!.accessTokenEnc)
    expect(after.every((a) => a.refreshTokenEnc !== null)).toBe(true)
    expect(
      (
        await rotatedAuth.vault.getAccessToken({
          userId: user.id,
          provider: 'mock',
          accountId: first!.id,
        })
      ).token,
    ).toBe(tokenBefore)
    expect(await rotatedAuth.vault.reencryptAll()).toEqual({ rewritten: 0 })
  })

  it('then the old key can be removed', async () => {
    const { t, user, key2, rotatedAuth } = await rotated()
    await rotatedAuth.vault.reencryptAll()
    const only2 = createAuth({ ...t.options, vault: { keys: { '2': key2 }, activeKeyVersion: 2 } })
    const [account] = await t.storage.accounts.listByUser(user.id)
    await expect(
      only2.vault.getAccessToken({ userId: user.id, provider: 'mock', accountId: account!.id }),
    ).resolves.toBeDefined()
  })

  it('new links are sealed under the active key from the start', async () => {
    const t = await setupOAuth()
    const { user, cookie } = await t.passwordUser()
    const key1 = Object.values(t.options.vault.keys)[0]!
    const rotatedOptions = {
      ...t.options,
      vault: { keys: { '1': key1, '2': newKey() }, activeKeyVersion: 2 },
    }
    const second = createAuth(rotatedOptions)
    const started = await second.handler(
      new Request('http://localhost:8080/api/auth/oauth/mock/start?intent=link', {
        headers: { cookie },
      }),
      { ip: '203.0.113.9' },
    )
    const location = new URL(started.headers.get('location')!)
    const flowCookie = started.headers.getSetCookie()[0]!.split(';')[0]!
    const authorized = t.mock.authorize(location, { sub: 'g-9', email: 'g9@provider.example' })
    await second.handler(
      new Request(
        `http://localhost:8080/api/auth/oauth/mock/callback?${new URLSearchParams({ code: authorized.code, state: authorized.state, iss: authorized.iss! })}`,
        { headers: { cookie: `${flowCookie}; ${cookie}` } },
      ),
      { ip: '203.0.113.9' },
    )
    const [account] = await t.storage.accounts.listByUser(user.id)
    expect(account!.encKeyVersion).toBe(2)
  })

  it('leaves a row whose old key is gone and carries on with the others', async () => {
    const { t, user, key2 } = await rotated()
    const [broken] = await t.storage.accounts.listByUser(user.id)
    // sealed under a key version this server no longer knows
    await t.storage.accounts.update(broken!.id, { encKeyVersion: 7 })
    const only2 = createAuth({
      ...t.options,
      vault: {
        keys: { '2': key2, '1': Object.values(t.options.vault.keys)[0]! },
        activeKeyVersion: 2,
      },
    })
    const result = await only2.vault.reencryptAll({ batchSize: 1 })
    expect(result.rewritten).toBe(2)
    expect((await t.storage.accounts.byId(broken!.id))!.encKeyVersion).toBe(7)
  })
})
