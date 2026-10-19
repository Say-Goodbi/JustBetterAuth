import { bytesToBase64Url, bytesToHex } from './encoding'

export function randomBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length))
}

/** URL-safe random string with `byteLength` bytes of entropy (default 256 bits). */
export function randomToken(byteLength = 32): string {
  return bytesToBase64Url(randomBytes(byteLength))
}

/**
 * UUIDv7: 48-bit millisecond timestamp, then random bits. Time-ordered ids keep
 * btree indexes compact. Ids are generated in application code (not by the
 * database) because they are used as encryption AAD before the row exists.
 */
export function uuidv7(nowMs: number = Date.now()): string {
  const bytes = randomBytes(16)
  let time = BigInt(nowMs)
  for (let i = 5; i >= 0; i--) {
    bytes[i] = Number(time & 0xffn)
    time >>= 8n
  }
  bytes[6] = (bytes[6]! & 0x0f) | 0x70
  bytes[8] = (bytes[8]! & 0x3f) | 0x80
  const hex = bytesToHex(bytes)
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}
