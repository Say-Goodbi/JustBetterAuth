import { describe, expect, it } from 'vitest'
import { utf8 } from '../../src/crypto/encoding'
import { base32Decode, base32Encode } from '../../src/twofactor/base32'
import {
  generateTotpSecret,
  hotp,
  normalizeTotpCode,
  otpauthUri,
  stepAt,
  totpAt,
  verifyTotp,
} from '../../src/twofactor/totp'

// RFC 4226 appendix D and RFC 6238 appendix B use the ASCII secret "12345678901234567890".
const RFC_SECRET = utf8('12345678901234567890')

describe('base32', () => {
  it('matches the RFC 4648 vectors', () => {
    const vectors: Array<[string, string]> = [
      ['', ''],
      ['f', 'MY'],
      ['fo', 'MZXQ'],
      ['foo', 'MZXW6'],
      ['foob', 'MZXW6YQ'],
      ['fooba', 'MZXW6YTB'],
      ['foobar', 'MZXW6YTBOI'],
    ]
    for (const [plain, encoded] of vectors) {
      expect(base32Encode(utf8(plain))).toBe(encoded)
      expect(new TextDecoder().decode(base32Decode(encoded))).toBe(plain)
    }
  })

  it('decodes lower case and padding, and refuses other characters', () => {
    expect(new TextDecoder().decode(base32Decode('mzxw6ytboi======'))).toBe('foobar')
    expect(() => base32Decode('MZXW1')).toThrow(TypeError)
    expect(() => base32Decode('MZ XW')).toThrow(TypeError)
  })

  it('round-trips random secrets', () => {
    for (let i = 0; i < 20; i++) {
      const secret = generateTotpSecret()
      expect(base32Decode(base32Encode(secret))).toEqual(secret)
    }
  })
})

describe('HOTP (RFC 4226 appendix D)', () => {
  it('produces the published codes for counters 0 to 9', async () => {
    const expected = [
      '755224',
      '287082',
      '359152',
      '969429',
      '338314',
      '254676',
      '287922',
      '162583',
      '399871',
      '520489',
    ]
    for (const [counter, code] of expected.entries())
      expect(await hotp(RFC_SECRET, counter)).toBe(code)
  })
})

describe('TOTP (RFC 6238 appendix B, SHA-1)', () => {
  it('produces the published 8-digit codes at the published times', async () => {
    const vectors: Array<[number, string]> = [
      [59, '94287082'],
      [1111111109, '07081804'],
      [1111111111, '14050471'],
      [1234567890, '89005924'],
      [2000000000, '69279037'],
      [20000000000, '65353130'],
    ]
    for (const [seconds, code] of vectors)
      expect(await totpAt(RFC_SECRET, new Date(seconds * 1000), 8)).toBe(code)
  })

  it('uses 30 second steps', () => {
    expect(stepAt(new Date(0))).toBe(0)
    expect(stepAt(new Date(29_999))).toBe(0)
    expect(stepAt(new Date(30_000))).toBe(1)
  })
})

describe('verifyTotp', () => {
  const now = new Date(1_700_000_010_000)
  const step = stepAt(now)
  const codeAt = (offset: number) => hotp(RFC_SECRET, step + offset)

  it('accepts the current code and returns its step', async () => {
    expect(await verifyTotp(RFC_SECRET, await codeAt(0), now, null)).toBe(step)
  })

  it('accepts one step of drift either way, and no more', async () => {
    expect(await verifyTotp(RFC_SECRET, await codeAt(-1), now, null)).toBe(step - 1)
    expect(await verifyTotp(RFC_SECRET, await codeAt(1), now, null)).toBe(step + 1)
    expect(await verifyTotp(RFC_SECRET, await codeAt(-2), now, null)).toBeNull()
    expect(await verifyTotp(RFC_SECRET, await codeAt(2), now, null)).toBeNull()
  })

  it('refuses a step that was already used, and anything older, but takes a newer one', async () => {
    expect(await verifyTotp(RFC_SECRET, await codeAt(0), now, step)).toBeNull()
    expect(await verifyTotp(RFC_SECRET, await codeAt(-1), now, step)).toBeNull()
    expect(await verifyTotp(RFC_SECRET, await codeAt(0), now, step - 1)).toBe(step)
    expect(await verifyTotp(RFC_SECRET, await codeAt(1), now, step)).toBe(step + 1)
  })

  it('ignores spaces and refuses anything that is not six digits', async () => {
    const code = await codeAt(0)
    expect(await verifyTotp(RFC_SECRET, `${code.slice(0, 3)} ${code.slice(3)}`, now, null)).toBe(
      step,
    )
    for (const bad of ['', '12345', '1234567', 'abcdef', '12345a', '١٢٣٤٥٦', code + code]) {
      expect(await verifyTotp(RFC_SECRET, bad, now, null), bad).toBeNull()
    }
  })

  it('a wrong secret never matches', async () => {
    expect(await verifyTotp(generateTotpSecret(), await codeAt(0), now, null)).toBeNull()
  })

  it('normalizeTotpCode', () => {
    expect(normalizeTotpCode(' 123 456 ')).toBe('123456')
    expect(normalizeTotpCode('12 34')).toBeNull()
  })
})

describe('otpauthUri', () => {
  it('builds the URI authenticator apps import', () => {
    const uri = otpauthUri({
      secret: utf8('12345678901234567890'),
      issuer: 'Dash board',
      account: 'ada@example.com',
    })
    expect(uri).toBe(
      'otpauth://totp/Dash%20board:ada%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Dash%20board&algorithm=SHA1&digits=6&period=30',
    )
  })
})
