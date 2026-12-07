// base64url tokens, or several joined by "." (the OAuth flow cookie)
const TOKEN = /^[A-Za-z0-9_.-]+$/

interface CookieFlags {
  secure: boolean
  /** Default `Lax`. */
  sameSite?: 'Lax' | 'Strict'
  domain?: string | undefined
}

const attributes = (flags: CookieFlags) => [
  'Path=/',
  ...(flags.domain ? [`Domain=${flags.domain}`] : []),
  'HttpOnly',
  `SameSite=${flags.sameSite ?? 'Lax'}`,
]

export function serializeSessionCookie(
  name: string,
  token: string,
  maxAgeSeconds: number,
  flags: CookieFlags,
): string {
  if (!TOKEN.test(token)) throw new TypeError('session token must be base64url')
  return [
    `${name}=${token}`,
    ...attributes(flags),
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
    ...(flags.secure ? ['Secure'] : []),
  ].join('; ')
}

export function serializeClearCookie(name: string, flags: CookieFlags): string {
  return [
    `${name}=`,
    ...attributes(flags),
    'Max-Age=0',
    'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
    ...(flags.secure ? ['Secure'] : []),
  ].join('; ')
}

/**
 * Reads one cookie from a `Cookie` header. Returns null when it is absent or empty,
 * and also when it appears more than once with different values: an attacker who can
 * plant a second cookie ("cookie tossing") must not be able to choose which one wins.
 */
export function readCookie(header: string | null, name: string): string | null {
  if (!header) return null
  let found: string | null = null
  for (const part of header.split(';')) {
    const separator = part.indexOf('=')
    if (separator === -1) continue
    if (part.slice(0, separator).trim() !== name) continue
    let value = part.slice(separator + 1).trim()
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"'))
      value = value.slice(1, -1)
    if (found !== null && found !== value) return null
    found = value
  }
  return found === '' ? null : found
}
