import { describe, expect, it } from 'vitest'
import type { Kv } from '../kv/types'

export interface KvHarness {
  kv: Kv
  /** Move time forward: a fake clock for the memory adapter, a real sleep for Redis. */
  advance(ms: number): Promise<void>
  close?(): Promise<void>
}

/**
 * Behaviour every Kv implementation must have. Run it against each adapter:
 * `runKvConformance('memory', async () => ({ kv, advance }))`.
 * TTLs are small so a real-sleep harness stays fast.
 */
export function runKvConformance(name: string, create: () => Promise<KvHarness>): void {
  describe(`Kv conformance: ${name}`, () => {
    const withKv = async (fn: (h: KvHarness) => Promise<void>) => {
      const harness = await create()
      try {
        await fn(harness)
      } finally {
        await harness.close?.()
      }
    }

    it('returns null for a missing key and the value after set', () =>
      withKv(async ({ kv }) => {
        expect(await kv.get('k')).toBeNull()
        await kv.set('k', 'v', 1000)
        expect(await kv.get('k')).toBe('v')
      }))

    it('expires keys after their ttl', () =>
      withKv(async ({ kv, advance }) => {
        await kv.set('k', 'v', 100)
        await advance(150)
        expect(await kv.get('k')).toBeNull()
      }))

    it('getDel returns a value exactly once, even under concurrency', () =>
      withKv(async ({ kv }) => {
        await kv.set('flow', 'state', 1000)
        const results = await Promise.all(Array.from({ length: 10 }, () => kv.getDel('flow')))
        expect(results.filter((value) => value === 'state')).toHaveLength(1)
        expect(await kv.get('flow')).toBeNull()
      }))

    it('setNx lets exactly one concurrent caller win and works again after expiry', () =>
      withKv(async ({ kv, advance }) => {
        const wins = await Promise.all(
          Array.from({ length: 10 }, (_, i) => kv.setNx('lock', `owner-${i}`, 100)),
        )
        expect(wins.filter(Boolean)).toHaveLength(1)
        await advance(150)
        expect(await kv.setNx('lock', 'later', 100)).toBe(true)
      }))

    it('incr creates at 1, counts up, and does not extend the ttl', () =>
      withKv(async ({ kv, advance }) => {
        expect(await kv.incr('rl', 200)).toBe(1)
        await advance(120)
        expect(await kv.incr('rl', 200)).toBe(2)
        await advance(120) // 240ms since creation: the window from the first hit is over
        expect(await kv.incr('rl', 200)).toBe(1)
      }))

    it('incr counts concurrent calls without losing any', () =>
      withKv(async ({ kv }) => {
        const counts = await Promise.all(Array.from({ length: 10 }, () => kv.incr('c', 1000)))
        expect([...counts].sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
      }))

    it('del removes a key', () =>
      withKv(async ({ kv }) => {
        await kv.set('k', 'v', 1000)
        await kv.del('k')
        expect(await kv.get('k')).toBeNull()
      }))

    it('delIfEquals only deletes when the value matches', () =>
      withKv(async ({ kv }) => {
        await kv.set('lock', 'me', 1000)
        expect(await kv.delIfEquals('lock', 'someone-else')).toBe(false)
        expect(await kv.get('lock')).toBe('me')
        expect(await kv.delIfEquals('lock', 'me')).toBe(true)
        expect(await kv.get('lock')).toBeNull()
        expect(await kv.delIfEquals('lock', 'me')).toBe(false)
      }))

    it('keeps keys independent', () =>
      withKv(async ({ kv }) => {
        await kv.set('a', '1', 1000)
        await kv.set('b', '2', 1000)
        await kv.del('a')
        expect(await kv.get('b')).toBe('2')
      }))
  })
}
