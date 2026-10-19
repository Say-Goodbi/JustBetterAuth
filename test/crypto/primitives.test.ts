import { describe, expect, it } from 'vitest'
import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  bytesToHex,
  concatBytes,
  fromUtf8,
  utf8,
} from '../../src/crypto/encoding'
import { hmacSha256, sha1, sha256, timingSafeEqual } from '../../src/crypto/hash'
import { randomBytes, randomToken, uuidv7 } from '../../src/crypto/random'

describe('encoding', () => {
  it('round-trips utf8', () => {
    expect(fromUtf8(utf8('héllo ✓'))).toBe('héllo ✓')
  })

  it('round-trips base64 and base64url, including bytes that need - and _', () => {
    const bytes = new Uint8Array([251, 255, 190, 0, 1, 2])
    expect(base64ToBytes(bytesToBase64(bytes))).toEqual(bytes)
    const url = bytesToBase64Url(bytes)
    expect(url).not.toMatch(/[+/=]/)
    expect(base64UrlToBytes(url)).toEqual(bytes)
  })

  it('encodes hex and concatenates', () => {
    expect(bytesToHex(new Uint8Array([0, 15, 255]))).toBe('000fff')
    expect(concatBytes(new Uint8Array([1]), new Uint8Array([2, 3]))).toEqual(
      new Uint8Array([1, 2, 3]),
    )
  })

  it('rejects invalid utf8 instead of silently replacing it', () => {
    expect(() => fromUtf8(new Uint8Array([0xff, 0xfe]))).toThrow()
  })
})

describe('hash', () => {
  it('sha256 matches the known vector for "abc"', async () => {
    expect(bytesToHex(await sha256('abc'))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    )
  })

  it('sha1 matches the known vector for "password" (used by the HIBP range API)', async () => {
    expect(bytesToHex(await sha1('password'))).toBe('5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8')
  })

  it('hmacSha256 matches RFC 4231 test case 2', async () => {
    expect(bytesToHex(await hmacSha256('Jefe', 'what do ya want for nothing?'))).toBe(
      '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
    )
  })

  it('timingSafeEqual compares content and length', () => {
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true)
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false)
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false)
  })
})

describe('random', () => {
  it('produces the requested length and different values', () => {
    expect(randomBytes(16)).toHaveLength(16)
    expect(randomToken()).not.toBe(randomToken())
    expect(base64UrlToBytes(randomToken(32))).toHaveLength(32)
  })

  it('uuidv7 has version 7, RFC variant, and sorts by time', () => {
    const a = uuidv7(1_700_000_000_000)
    const b = uuidv7(1_700_000_000_001)
    expect(a).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
    expect(a.slice(0, 13) < b.slice(0, 13)).toBe(true)
  })

  it('uuidv7 embeds the timestamp in the first 48 bits', () => {
    const id = uuidv7(1_700_000_000_000)
    const ms = parseInt(id.replaceAll('-', '').slice(0, 12), 16)
    expect(ms).toBe(1_700_000_000_000)
  })
})
