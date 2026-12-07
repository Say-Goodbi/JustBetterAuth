import type { Kv } from '../kv/types'
import type { Clock } from './clock'
import { AuthError } from './errors'

export interface RateRule {
  /** Bucket name, e.g. `sign-in:ip`. */
  name: string
  limit: number
  windowSeconds: number
}

export interface RateResult {
  allowed: boolean
  count: number
  remaining: number
  retryAfterSeconds: number
}

export interface RateLimiter {
  /** Counts one hit and reports whether it is within the limit. */
  hit(rule: RateRule, key: string): Promise<RateResult>
  /** Like `hit` but throws RATE_LIMITED (with retryAfterSeconds) when over the limit. */
  enforce(rule: RateRule, key: string): Promise<void>
  /** Throws RATE_LIMITED when the limit is already used up, without counting a hit. */
  check(rule: RateRule, key: string): Promise<void>
}

/** Every built-in rule, by name: the keys `rateLimits` accepts. */
export const RATE_RULE_NAMES = [
  'change:user',
  'email-send:address',
  'email-send:ip',
  'email-verify:ip',
  'forgot:address',
  'forgot:ip',
  'mfa-verify:ip',
  'mfa-verify:user',
  'native-link:user',
  'oauth-callback:ip',
  'oauth-exchange:ip',
  'oauth-start:ip',
  'reset:ip',
  'sign-in:email',
  'sign-in:email-ip',
  'sign-in:ip',
  'sign-up:address',
  'sign-up:ip',
  'two-factor-codes:user',
  'two-factor-confirm:user',
  'two-factor-disable:user',
  'two-factor-enable:user',
] as const

export type RateRuleName = (typeof RATE_RULE_NAMES)[number]

/** Per-rule changes from the `rateLimits` option: new numbers, or `false` to turn the rule off. */
export type RateOverrides = Partial<
  Record<string, { limit?: number; windowSeconds?: number } | false>
>

/** Fixed-window counters in the Kv. Blocked attempts still count, so hammering does not help. */
export function createRateLimiter(
  kv: Kv,
  clock: Clock,
  overrides: RateOverrides = {},
): RateLimiter {
  // The rule as configured, or null when the app turned it off.
  const effective = (rule: RateRule): RateRule | null => {
    const override = overrides[rule.name]
    if (override === false) return null
    return override ? { ...rule, ...override } : rule
  }
  const windowOf = (rule: RateRule) => {
    const windowMs = rule.windowSeconds * 1000
    const nowMs = clock().getTime()
    const bucket = Math.floor(nowMs / windowMs)
    return { windowMs, bucket, retryAfterSeconds: ((bucket + 1) * windowMs - nowMs) / 1000 }
  }
  const bucketKey = (rule: RateRule, key: string, bucket: number) =>
    `rl:${rule.name}:${key}:${bucket}`
  const limited = (retryAfterSeconds: number) =>
    new AuthError('RATE_LIMITED', undefined, { retryAfterSeconds })

  async function hit(configured: RateRule, key: string): Promise<RateResult> {
    const rule = effective(configured)
    if (!rule) return { allowed: true, count: 0, remaining: configured.limit, retryAfterSeconds: 0 }
    const { windowMs, bucket, retryAfterSeconds } = windowOf(rule)
    const count = await kv.incr(bucketKey(rule, key, bucket), windowMs)
    return {
      allowed: count <= rule.limit,
      count,
      remaining: Math.max(0, rule.limit - count),
      retryAfterSeconds,
    }
  }

  return {
    hit,
    async enforce(rule, key) {
      const result = await hit(rule, key)
      if (!result.allowed) throw limited(result.retryAfterSeconds)
    },
    async check(configured, key) {
      const rule = effective(configured)
      if (!rule) return
      const { bucket, retryAfterSeconds } = windowOf(rule)
      const count = Number((await kv.get(bucketKey(rule, key, bucket))) ?? 0)
      if (count >= rule.limit) throw limited(retryAfterSeconds)
    },
  }
}

/**
 * Key for per-client limits. IPv4 is used as is. IPv6 is reduced to its /64 prefix:
 * one customer usually owns a whole /64, so keying on the full address lets an attacker
 * rotate through 2^64 addresses and never be limited.
 */
export function ipKey(ip: string): string {
  let address = ip.trim().toLowerCase().split('%')[0]! // drop a zone id such as %eth0
  const bracketed = address.match(/^\[([^\]]+)\](?::\d{1,5})?$/) // [v6] or [v6]:port
  if (bracketed) address = bracketed[1]!
  else {
    const withPort = address.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/) // v4:port
    if (withPort) address = withPort[1]!
  }

  const v4 = parseIpv4(address)
  if (v4) return v4.join('.')

  const groups = parseIpv6(address)
  if (!groups) return INVALID_IP_KEY

  // IPv4-mapped (::ffff:a.b.c.d in any spelling) is the same client as plain IPv4.
  if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
    return [groups[6]! >> 8, groups[6]! & 0xff, groups[7]! >> 8, groups[7]! & 0xff].join('.')
  }
  return `${groups
    .slice(0, 4)
    .map((group) => group.toString(16).padStart(4, '0'))
    .join(':')}::/64`
}

/**
 * The address in canonical text form, or null when `ip` is not a bare IP address (a port, brackets,
 * a zone id or garbage). Used before an address is stored in an `inet` column.
 */
export function normalizeIp(ip: string): string | null {
  const text = ip.trim().toLowerCase()
  const v4 = parseIpv4(text)
  if (v4) return v4.join('.')
  return parseIpv6(text) ? text : null
}

/** Shared bucket for anything that is not an IP address, so garbage cannot mint new buckets. */
const INVALID_IP_KEY = 'invalid'

function parseIpv4(text: string): number[] | null {
  const parts = text.split('.')
  if (parts.length !== 4) return null
  const octets: number[] = []
  for (const part of parts) {
    // Decimal only, no leading zeros (some parsers read them as octal), 0-255.
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null
    const value = Number(part)
    if (value > 255) return null
    octets.push(value)
  }
  return octets
}

/** Eight 16-bit groups, or null when the text is not a valid IPv6 address. */
function parseIpv6(text: string): number[] | null {
  if (!text.includes(':')) return null
  const halves = text.split('::')
  if (halves.length > 2) return null

  const toGroups = (part: string): number[] | null => {
    if (part === '') return []
    const out: number[] = []
    const pieces = part.split(':')
    for (const [index, piece] of pieces.entries()) {
      if (index === pieces.length - 1 && piece.includes('.')) {
        const v4 = parseIpv4(piece) // embedded IPv4 occupies the last two groups
        if (!v4) return null
        out.push((v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!)
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(piece)) return null
        out.push(parseInt(piece, 16))
      }
    }
    return out
  }

  const head = toGroups(halves[0]!)
  const tail = halves.length === 2 ? toGroups(halves[1]!) : []
  if (!head || !tail) return null

  if (halves.length === 1) return head.length === 8 ? head : null
  const fill = 8 - head.length - tail.length
  if (fill < 1) return null // "::" must stand for at least one group
  return [...head, ...Array<number>(fill).fill(0), ...tail]
}
