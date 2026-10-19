import { describe, expect, it } from 'vitest'
import { AuthError, ConfigError } from '../../src/core/errors'
import { bytesToBase64, utf8 } from '../../src/crypto/encoding'
import { randomBytes } from '../../src/crypto/random'
import { createSealer } from '../../src/vault/seal'

const key = () => bytesToBase64(randomBytes(32))
const K1 = key()
const K2 = key()
const sealer = createSealer({ keys: { '1': K1 }, activeKeyVersion: 1 })

function contains(haystack: Uint8Array, needle: Uint8Array): boolean {
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) continue outer
    return true
  }
  return false
}

describe('createSealer', () => {
  it('round-trips a secret', async () => {
    const { ciphertext, keyVersion } = await sealer.seal({
      rowId: 'row-1',
      column: 'access',
      plaintext: 'ya29.token',
    })
    expect(await sealer.open({ rowId: 'row-1', column: 'access', ciphertext, keyVersion })).toBe(
      'ya29.token',
    )
  })

  it('stores iv(12) | tag(16) | ciphertext and never the plaintext', async () => {
    const plaintext = 'super-secret-access-token'
    const { ciphertext } = await sealer.seal({ rowId: 'r', column: 'access', plaintext })
    expect(ciphertext.length).toBe(12 + 16 + utf8(plaintext).length)
    expect(contains(ciphertext, utf8(plaintext))).toBe(false)
  })

  it('uses a fresh IV every time', async () => {
    const a = await sealer.seal({ rowId: 'r', column: 'access', plaintext: 'same' })
    const b = await sealer.seal({ rowId: 'r', column: 'access', plaintext: 'same' })
    expect(a.ciphertext).not.toEqual(b.ciphertext)
  })

  it('refuses a ciphertext moved to another row or column (AAD)', async () => {
    const { ciphertext, keyVersion } = await sealer.seal({
      rowId: 'row-1',
      column: 'access',
      plaintext: 'x',
    })
    await expect(
      sealer.open({ rowId: 'row-2', column: 'access', ciphertext, keyVersion }),
    ).rejects.toMatchObject({ code: 'DECRYPT_FAILED' })
    await expect(
      sealer.open({ rowId: 'row-1', column: 'refresh', ciphertext, keyVersion }),
    ).rejects.toMatchObject({ code: 'DECRYPT_FAILED' })
  })

  it.each([
    ['iv', 0],
    ['tag', 12],
    ['body', 28],
  ])('detects tampering in the %s', async (_name, index) => {
    const { ciphertext, keyVersion } = await sealer.seal({
      rowId: 'r',
      column: 'access',
      plaintext: 'abcdef',
    })
    const tampered = ciphertext.slice()
    tampered[index] = tampered[index]! ^ 1
    await expect(
      sealer.open({ rowId: 'r', column: 'access', ciphertext: tampered, keyVersion }),
    ).rejects.toBeInstanceOf(AuthError)
  })

  it('rejects truncated input and unknown key versions', async () => {
    await expect(
      sealer.open({ rowId: 'r', column: 'c', ciphertext: new Uint8Array(10), keyVersion: 1 }),
    ).rejects.toMatchObject({ code: 'DECRYPT_FAILED' })
    const { ciphertext } = await sealer.seal({ rowId: 'r', column: 'c', plaintext: 'x' })
    await expect(
      sealer.open({ rowId: 'r', column: 'c', ciphertext, keyVersion: 9 }),
    ).rejects.toMatchObject({ code: 'DECRYPT_FAILED' })
  })

  it('supports key rotation: old rows stay readable, new writes use the active key', async () => {
    const old = await sealer.seal({ rowId: 'r', column: 'access', plaintext: 'legacy' })
    const rotated = createSealer({ keys: { '1': K1, '2': K2 }, activeKeyVersion: 2 })
    expect(
      await rotated.open({
        rowId: 'r',
        column: 'access',
        ciphertext: old.ciphertext,
        keyVersion: 1,
      }),
    ).toBe('legacy')
    expect(rotated.needsReencrypt(1)).toBe(true)
    expect(rotated.needsReencrypt(2)).toBe(false)
    const fresh = await rotated.seal({ rowId: 'r', column: 'access', plaintext: 'new' })
    expect(fresh.keyVersion).toBe(2)
    // After the old key is removed, old rows can no longer be read.
    const only2 = createSealer({ keys: { '2': K2 }, activeKeyVersion: 2 })
    await expect(
      only2.open({ rowId: 'r', column: 'access', ciphertext: old.ciphertext, keyVersion: 1 }),
    ).rejects.toMatchObject({ code: 'DECRYPT_FAILED' })
  })

  it('handles empty and non-ASCII secrets', async () => {
    for (const plaintext of ['', 'ünïcödé ✓ 🔐']) {
      const { ciphertext, keyVersion } = await sealer.seal({ rowId: 'r', column: 'c', plaintext })
      expect(await sealer.open({ rowId: 'r', column: 'c', ciphertext, keyVersion })).toBe(plaintext)
    }
  })

  it('rejects ambiguous AAD parts', async () => {
    await expect(sealer.seal({ rowId: 'a:b', column: 'c', plaintext: 'x' })).rejects.toBeInstanceOf(
      TypeError,
    )
    await expect(sealer.seal({ rowId: 'a', column: '', plaintext: 'x' })).rejects.toBeInstanceOf(
      TypeError,
    )
  })
})

describe('createSealer config validation', () => {
  it.each([
    ['no keys', { keys: {}, activeKeyVersion: 1 }],
    ['key of 16 bytes', { keys: { '1': bytesToBase64(randomBytes(16)) }, activeKeyVersion: 1 }],
    ['active version missing', { keys: { '1': K1 }, activeKeyVersion: 2 }],
    ['non-integer version', { keys: { one: K1 }, activeKeyVersion: 1 }],
    ['version 0', { keys: { '0': K1 }, activeKeyVersion: 0 }],
    ['not base64', { keys: { '1': '***' }, activeKeyVersion: 1 }],
  ])('throws ConfigError for %s', (_name, config) => {
    expect(() => createSealer(config)).toThrow(ConfigError)
  })

  it('never puts key material in the error message', () => {
    const bad = bytesToBase64(randomBytes(16))
    try {
      createSealer({ keys: { '1': bad }, activeKeyVersion: 1 })
    } catch (error) {
      expect((error as Error).message).not.toContain(bad)
    }
  })
})
