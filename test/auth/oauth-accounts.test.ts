import { describe, expect, it } from 'vitest'
import { newAccount, sealTokens } from '../../src/auth/oauth-accounts'
import { buildDeps } from '../../src/auth/deps'
import { createMemoryKv, createMemoryStorage } from '../../src/adapters/memory'
import { bytesToBase64 } from '../../src/crypto/encoding'
import { randomBytes } from '../../src/crypto/random'
import { createSealer } from '../../src/vault/seal'

const k1 = bytesToBase64(randomBytes(32))
const k2 = bytesToBase64(randomBytes(32))
const depsWith = (vault: { keys: Record<string, string>; activeKeyVersion: number }) =>
  buildDeps({
    baseUrl: 'http://localhost:8080',
    storage: createMemoryStorage(),
    kv: createMemoryKv(),
    vault,
  })

describe('sealing provider tokens', () => {
  it('encrypts under the row id, and an absent refresh token is kept', async () => {
    const deps = depsWith({ keys: { '1': k1 }, activeKeyVersion: 1 })
    const identity = { accountId: 'a-1', email: 'a@b.co', emailVerified: true, profile: {} }
    const first = await newAccount(deps, {
      userId: 'u',
      provider: 'mock',
      identity,
      tokens: { accessToken: 'at-1', refreshToken: 'rt-1', expiresInSeconds: 60, scopes: ['x'] },
      isLoginIdentity: false,
    })
    const sealer = createSealer({ keys: { '1': k1 }, activeKeyVersion: 1 })
    expect(
      await sealer.open({
        rowId: first.id,
        column: 'refresh',
        ciphertext: first.refreshTokenEnc!,
        keyVersion: 1,
      }),
    ).toBe('rt-1')

    const second = await sealTokens(deps, first.id, { accessToken: 'at-2', scopes: ['x'] }, first)
    expect(
      await sealer.open({
        rowId: first.id,
        column: 'access',
        ciphertext: second.accessTokenEnc,
        keyVersion: second.encKeyVersion,
      }),
    ).toBe('at-2')
    expect(
      await sealer.open({
        rowId: first.id,
        column: 'refresh',
        ciphertext: second.refreshTokenEnc!,
        keyVersion: second.encKeyVersion,
      }),
    ).toBe('rt-1')
  })

  it('re-encrypts a kept refresh token under the active key, so a row never mixes key versions', async () => {
    const old = depsWith({ keys: { '1': k1 }, activeKeyVersion: 1 })
    const identity = { accountId: 'a-1', emailVerified: false, profile: {} }
    const account = await newAccount(old, {
      userId: 'u',
      provider: 'mock',
      identity,
      tokens: { accessToken: 'at-1', refreshToken: 'rt-1', scopes: [] },
      isLoginIdentity: false,
    })
    expect(account.encKeyVersion).toBe(1)

    const rotated = depsWith({ keys: { '1': k1, '2': k2 }, activeKeyVersion: 2 })
    const sealed = await sealTokens(
      rotated,
      account.id,
      { accessToken: 'at-2', scopes: [] },
      account,
    )
    expect(sealed.encKeyVersion).toBe(2)
    const sealer = createSealer({ keys: { '2': k2 }, activeKeyVersion: 2 })
    expect(
      await sealer.open({
        rowId: account.id,
        column: 'refresh',
        ciphertext: sealed.refreshTokenEnc!,
        keyVersion: 2,
      }),
    ).toBe('rt-1')
  })

  it('has no refresh token when there never was one, and no expiry when none was reported', async () => {
    const deps = depsWith({ keys: { '1': k1 }, activeKeyVersion: 1 })
    const sealed = await sealTokens(deps, 'row', { accessToken: 'at', scopes: [] })
    expect(sealed.refreshTokenEnc).toBeNull()
    expect(sealed.expiresAt).toBeNull()
  })
})
