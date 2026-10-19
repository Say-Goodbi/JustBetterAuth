import { utf8 } from '../crypto/encoding'
import { sha256 } from '../crypto/hash'
import { randomBytes } from '../crypto/random'

/** No 0/O, 1/I/L: a code read from paper or a screen must not be ambiguous. */
const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'
/**
 * 16 characters of a 31-letter alphabet: about 79 bits. That is what makes storing only a hash
 * safe: with a database leak and no encryption key, enumerating the codes is out of reach (a
 * 10-character code, 49 bits, would fall to one GPU-day for every user at once).
 */
const LENGTH = 16
const GROUP = 4
export const BACKUP_CODE_COUNT = 10

function randomCode(): string {
  let out = ''
  // Rejection sampling: 256 is not a multiple of 31, so bytes above the last full multiple are dropped.
  const limit = 256 - (256 % ALPHABET.length)
  while (out.length < LENGTH) {
    for (const byte of randomBytes(LENGTH * 2)) {
      if (byte < limit && out.length < LENGTH) out += ALPHABET[byte % ALPHABET.length]
    }
  }
  return out
}

/** Codes as shown to the user once: `XXXX-XXXX-XXXX-XXXX`. */
export function generateBackupCodes(count = BACKUP_CODE_COUNT): string[] {
  return Array.from({ length: count }, () => {
    const code = randomCode()
    const groups: string[] = []
    for (let i = 0; i < LENGTH; i += GROUP) groups.push(code.slice(i, i + GROUP))
    return groups.join('-')
  })
}

/**
 * What a person typed, reduced to the 16 characters, or null when it cannot be a backup code.
 * Only ASCII letters are upper-cased: `toUpperCase` would turn "ſ" or "ß" into letters of the alphabet.
 */
export function normalizeBackupCode(input: string): string | null {
  const code = input.replace(/[\s-]+/g, '').replace(/[a-z]/g, (c) => c.toUpperCase())
  if (code.length !== LENGTH) return null
  for (const char of code) if (!ALPHABET.includes(char)) return null
  return code
}

/**
 * SHA-256 of `userId:code`: all that is stored. Binding the user means one precomputed table does
 * not serve every account; the 79 bits of entropy are what keep the hash from being enumerated.
 */
export async function hashBackupCode(userId: string, input: string): Promise<Uint8Array | null> {
  const code = normalizeBackupCode(input)
  return code === null ? null : sha256(utf8(`${userId}:${code}`))
}
