import { describe, expect, it, vi } from 'vitest'
import { bytesToHex } from '../../src/crypto/encoding'
import {
  BACKUP_CODE_COUNT,
  generateBackupCodes,
  hashBackupCode,
  normalizeBackupCode,
} from '../../src/twofactor/backup-codes'

const GROUP = '[A-HJKMNP-Z2-9]{4}'

describe('backup codes', () => {
  it('generates ten distinct XXXX-XXXX-XXXX-XXXX codes (about 79 bits) from an unambiguous alphabet', () => {
    const codes = generateBackupCodes()
    expect(codes).toHaveLength(BACKUP_CODE_COUNT)
    expect(new Set(codes).size).toBe(BACKUP_CODE_COUNT)
    for (const code of codes)
      expect(code).toMatch(new RegExp(`^${GROUP}-${GROUP}-${GROUP}-${GROUP}$`))
  })

  it('uses every character of the alphabet', () => {
    const seen = new Set<string>()
    for (const code of generateBackupCodes(500))
      for (const c of code.replaceAll('-', '')) seen.add(c)
    expect(seen.size).toBe(31)
  })

  it('accepts what a person types: any case, with or without dashes, spaces around', () => {
    expect(normalizeBackupCode('abcd-efgh-jkmn-pqrs')).toBe('ABCDEFGHJKMNPQRS')
    expect(normalizeBackupCode('  ABCD EFGH JKMN PQRS ')).toBe('ABCDEFGHJKMNPQRS')
    expect(normalizeBackupCode('ABCDEFGHJKMNPQRS')).toBe('ABCDEFGHJKMNPQRS')
  })

  it('refuses the wrong length and characters outside the alphabet, including look-alike Unicode', () => {
    for (const bad of [
      '',
      'ABCD',
      'ABCDEFGHJKMNPQRST',
      'ABCDEFGHJKMNPQR0',
      'ABCDEFGHJKMNPQRI',
      'ABCDEFGHJKMNPQRO',
      'ABCDEFGHJKMNPQR!',
      '\u017fBCDEFGHJKMNPQRS',
      'ABCDEFGHJKMNPQR\u00df',
    ]) {
      expect(normalizeBackupCode(bad), bad).toBeNull()
    }
  })

  it('hashes the normalized form bound to the user: every spelling has one hash, other users get another', async () => {
    const a = await hashBackupCode('user-1', 'abcd-efgh-jkmn-pqrs')
    expect(a).toEqual(await hashBackupCode('user-1', 'ABCD EFGH JKMN PQRS'))
    expect(a).toHaveLength(32)
    expect(await hashBackupCode('user-2', 'abcd-efgh-jkmn-pqrs')).not.toEqual(a)
    expect(await hashBackupCode('user-1', 'ABCD-EFGH-JKMN-PQRT')).not.toEqual(a)
    expect(await hashBackupCode('user-1', 'nope')).toBeNull()
    expect(bytesToHex(a!)).toMatch(/^[0-9a-f]{64}$/)
  })
})

describe('backup code sampling', () => {
  it('drops random bytes that would bias the alphabet (248 and above) instead of folding them in', async () => {
    vi.resetModules()
    // First draw: only bytes that must be dropped. Second draw: all zeros, the first letter.
    let calls = 0
    vi.doMock('../../src/crypto/random', () => ({
      randomBytes: (length: number) => new Uint8Array(length).fill(calls++ === 0 ? 250 : 0),
    }))
    const { generateBackupCodes: fresh } = await import('../../src/twofactor/backup-codes')
    expect(fresh(1)).toEqual(['AAAA-AAAA-AAAA-AAAA'])
    expect(calls).toBeGreaterThan(1)
    vi.doUnmock('../../src/crypto/random')
    vi.resetModules()
  })
})
