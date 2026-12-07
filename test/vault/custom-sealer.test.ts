import { describe, expect, it } from 'vitest'
import { ConfigError } from '../../src/core/errors'
import { createSealer, type Sealer } from '../../src/vault/seal'
import { setupOAuth } from '../auth/oauth-helpers'
import { setup } from '../auth/helpers'
import { enableFor, signedIn } from '../auth/two-factor-helpers'

/** Stands in for a KMS-backed sealer: records what the library asks of it. */
function recordingSealer() {
  const inner = createSealer({ keys: { 7: Buffer.alloc(32, 7).toString('base64') }, activeKeyVersion: 7 })
  const calls: Array<{ op: 'seal' | 'open'; rowId: string; column: string }> = []
  const sealer: Sealer = {
    activeKeyVersion: 7,
    needsReencrypt: (version) => version !== 7,
    async seal(input) {
      calls.push({ op: 'seal', rowId: input.rowId, column: input.column })
      return inner.seal(input)
    },
    async open(input) {
      calls.push({ op: 'open', rowId: input.rowId, column: input.column })
      return inner.open(input)
    },
  }
  return { sealer, calls }
}

describe('vault.sealer', () => {
  it('seals and opens provider tokens with the app sealer, bound to their row', async () => {
    const { sealer, calls } = recordingSealer()
    const t = await setupOAuth({}, { vault: { sealer } })
    const { user, cookie } = await t.passwordUser('bob@example.com')
    await t.link(cookie, 'b-1')
    const [account] = await t.storage.accounts.listByUser(user.id)
    expect(account!.encKeyVersion).toBe(7)
    expect(calls).toContainEqual({ op: 'seal', rowId: account!.id, column: 'access' })

    const { token } = await t.auth.vault.getAccessToken({
      userId: user.id,
      provider: t.mock.provider.id,
    })
    expect(token).toMatch(/^mock-at-/)
    expect(calls).toContainEqual({ op: 'open', rowId: account!.id, column: 'access' })
  })

  it('seals two-step secrets with it too', async () => {
    const { sealer, calls } = recordingSealer()
    const t = setup({ vault: { sealer } })
    const { cookie } = await signedIn(t)
    expect((await enableFor(t, cookie)).status).toBe(200)
    expect(calls.some((call) => call.op === 'seal' && call.column === 'totp')).toBe(true)
  })

  it('needs exactly one of keys and sealer, and a well-formed sealer', () => {
    const { sealer } = recordingSealer()
    const keys = { keys: { 1: Buffer.alloc(32, 1).toString('base64') }, activeKeyVersion: 1 }
    for (const vault of [
      { ...keys, sealer },
      {},
      { sealer, activeKeyVersion: 1 },
      { keys: keys.keys },
      { sealer: { ...sealer, open: undefined } },
      { sealer: { ...sealer, activeKeyVersion: 0 } },
    ]) {
      expect(() => setup({ vault: vault as never }), JSON.stringify(Object.keys(vault))).toThrow(
        ConfigError,
      )
    }
  })
})
