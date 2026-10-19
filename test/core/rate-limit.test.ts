import { describe, expect, it } from 'vitest'
import { createMemoryKv } from '../../src/adapters/memory/kv'
import { AuthError } from '../../src/core/errors'
import { createRateLimiter, ipKey, type RateRule } from '../../src/core/rate-limit'
import { createFakeClock } from '../../src/testing/clock'

const rule: RateRule = { name: 'sign-in', limit: 3, windowSeconds: 60 }

function setup() {
  const clock = createFakeClock(new Date('2026-01-01T00:00:00.000Z'))
  return { clock, limiter: createRateLimiter(createMemoryKv({ now: clock.now }), clock.now) }
}

describe('rate limiter', () => {
  it('allows up to the limit and blocks the next hit', async () => {
    const { limiter } = setup()
    for (let i = 1; i <= 3; i++) {
      const result = await limiter.hit(rule, 'ip-1')
      expect(result).toMatchObject({ allowed: true, count: i, remaining: 3 - i })
    }
    expect(await limiter.hit(rule, 'ip-1')).toMatchObject({ allowed: false, remaining: 0 })
  })

  it('enforce throws RATE_LIMITED with a retry delay', async () => {
    const { limiter, clock } = setup()
    clock.advance(20_000)
    for (let i = 0; i < 3; i++) await limiter.enforce(rule, 'ip-1')
    const error = await limiter.enforce(rule, 'ip-1').catch((e: unknown) => e as AuthError)
    expect(error).toBeInstanceOf(AuthError)
    expect(error).toMatchObject({ code: 'RATE_LIMITED', status: 429 })
    expect((error as AuthError).details).toEqual({ retryAfterSeconds: 40 })
  })

  it('starts a fresh window afterwards and keeps keys and rules independent', async () => {
    const { limiter, clock } = setup()
    for (let i = 0; i < 4; i++) await limiter.hit(rule, 'ip-1')
    expect((await limiter.hit(rule, 'ip-2')).allowed).toBe(true)
    expect((await limiter.hit({ ...rule, name: 'sign-up' }, 'ip-1')).allowed).toBe(true)
    clock.advance(60_000)
    expect(await limiter.hit(rule, 'ip-1')).toMatchObject({ allowed: true, count: 1 })
  })
})

describe('ipKey', () => {
  it('keeps IPv4 as is', () => {
    expect(ipKey('203.0.113.7')).toBe('203.0.113.7')
    expect(ipKey(' 203.0.113.7 ')).toBe('203.0.113.7')
  })

  it('unwraps IPv4-mapped IPv6 so both spellings share a bucket', () => {
    expect(ipKey('::ffff:203.0.113.7')).toBe('203.0.113.7')
    expect(ipKey('::FFFF:203.0.113.7')).toBe('203.0.113.7')
  })

  it('collapses addresses inside one /64 to one key and separates different /64s', () => {
    const a = ipKey('2001:db8:abcd:12::1')
    expect(ipKey('2001:db8:abcd:12:ffff:ffff:ffff:ffff')).toBe(a)
    expect(ipKey('2001:0DB8:ABCD:0012:0:0:0:5')).toBe(a)
    expect(ipKey('2001:db8:abcd:13::1')).not.toBe(a)
  })

  it('handles compressed, leading-zero, loopback and zone-id forms', () => {
    expect(ipKey('::1')).toBe('0000:0000:0000:0000::/64')
    expect(ipKey('::')).toBe('0000:0000:0000:0000::/64')
    expect(ipKey('fe80::1%eth0')).toBe(ipKey('fe80::2'))
    expect(ipKey('2001:db8::')).toBe('2001:0db8:0000:0000::/64')
  })
})
