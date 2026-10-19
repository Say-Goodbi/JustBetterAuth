import { asBuffer } from './subtle'

type Data = Uint8Array | string

export async function sha256(data: Data): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', asBuffer(data)))
}

/** SHA-1 exists only for the HIBP k-anonymity range API. Never use it for anything else. */
export async function sha1(data: Data): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-1', asBuffer(data)))
}

export async function hmacSha256(key: Data, data: Data): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    asBuffer(key),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  return new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, asBuffer(data)))
}

/** HMAC-SHA-1, only for TOTP/HOTP (RFC 4226 and 6238 are defined over it; authenticator apps expect it). */
export async function hmacSha1(key: Data, data: Data): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    asBuffer(key),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  )
  return new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, asBuffer(data)))
}

/** Constant-time comparison. Different lengths are simply unequal (length is not secret here). */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!
  return diff === 0
}
