import { utf8 } from '../crypto/encoding'
import { hmacSha1, timingSafeEqual } from '../crypto/hash'
import { randomBytes } from '../crypto/random'
import { base32Encode } from './base32'

/** RFC 6238 with the parameters every authenticator app supports: SHA-1, 6 digits, 30 seconds. */
export const TOTP_PERIOD_SECONDS = 30
export const TOTP_DIGITS = 6
/** Steps either side of "now" that are accepted (clock drift between phone and server). */
export const TOTP_WINDOW = 1

/** 20 random bytes, the size of the SHA-1 block output (RFC 4226 section 4). */
export function generateTotpSecret(): Uint8Array {
  return randomBytes(20)
}

/** The time step a moment falls in. */
export const stepAt = (date: Date): number =>
  Math.floor(date.getTime() / 1000 / TOTP_PERIOD_SECONDS)

/** RFC 4226 HOTP: the code for one counter value. */
export async function hotp(
  secret: Uint8Array,
  counter: number,
  digits = TOTP_DIGITS,
): Promise<string> {
  const message = new Uint8Array(8)
  new DataView(message.buffer).setBigUint64(0, BigInt(counter))
  const mac = await hmacSha1(secret, message)
  const offset = mac[19]! & 0x0f
  const binary =
    ((mac[offset]! & 0x7f) << 24) |
    (mac[offset + 1]! << 16) |
    (mac[offset + 2]! << 8) |
    mac[offset + 3]!
  return String(binary % 10 ** digits).padStart(digits, '0')
}

export const totpAt = (secret: Uint8Array, date: Date, digits = TOTP_DIGITS) =>
  hotp(secret, stepAt(date), digits)

/** The code as a person types it: digits only, spaces ignored. Anything else is not a code. */
export function normalizeTotpCode(input: string): string | null {
  const code = input.replace(/\s+/g, '')
  return /^\d{6}$/.test(code) ? code : null
}

/**
 * Checks a code against the steps around `now`. Returns the step that matched, or null. A step at
 * or before `lastUsedStep` is refused even if the code is right: one code works once, so a code
 * seen by an eavesdropper cannot be replayed inside its 90 second window. All candidate steps are
 * always computed and compared in constant time.
 */
export async function verifyTotp(
  secret: Uint8Array,
  input: string,
  now: Date,
  lastUsedStep: number | null,
): Promise<number | null> {
  const code = normalizeTotpCode(input)
  if (code === null || !Number.isFinite(now.getTime())) return null
  const current = stepAt(now)
  let matched: number | null = null
  for (let step = current - TOTP_WINDOW; step <= current + TOTP_WINDOW; step++) {
    const expected = await hotp(secret, step)
    if (timingSafeEqual(utf8(expected), utf8(code)) && matched === null) matched = step
  }
  if (matched === null) return null
  return lastUsedStep !== null && matched <= lastUsedStep ? null : matched
}

/** The `otpauth://` URI that authenticator apps import (usually through a QR code). */
export function otpauthUri(input: { secret: Uint8Array; issuer: string; account: string }): string {
  const label = `${encodeURIComponent(input.issuer)}:${encodeURIComponent(input.account)}`
  const query = new URLSearchParams({
    secret: base32Encode(input.secret),
    issuer: input.issuer,
    algorithm: 'SHA1',
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD_SECONDS),
  })
  return `otpauth://totp/${label}?${query.toString().replace(/\+/g, '%20')}`
}
