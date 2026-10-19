import { describe, expect, it } from 'vitest'
import { createMemoryKv } from '../../src/adapters/memory/kv'
import { createFakeClock } from '../../src/testing/clock'

// Final review, Important finding 8: the rate limiter writes a key per client and window. Keys
// that are never read again must not stay in memory forever.
describe('memory kv: expired entries are swept', () => {
  it('drops expired entries that nobody reads again, while keeping live ones', async () => {
    const clock = createFakeClock()
    const kv = createMemoryKv({ now: clock.now })

    for (let i = 0; i < 2500; i++) await kv.set(`short:${i}`, 'x', 100)
    clock.advance(200) // every "short" entry is now expired but nothing has read it
    for (let i = 0; i < 1500; i++) await kv.set(`long:${i}`, 'x', 60_000)

    // Without sweeping this is 4000.
    expect(kv.size).toBeLessThan(2000)
    expect(await kv.get('long:0')).toBe('x')
    expect(await kv.get('long:1499')).toBe('x')
    expect(await kv.get('short:0')).toBeNull()
  })

  it('counts incr and setNx creations as writes', async () => {
    const clock = createFakeClock()
    const kv = createMemoryKv({ now: clock.now })
    for (let i = 0; i < 1200; i++) await kv.incr(`rl:${i}`, 100)
    clock.advance(200)
    for (let i = 0; i < 1200; i++) await kv.setNx(`lock:${i}`, 'x', 60_000)
    expect(kv.size).toBeLessThan(1500)
  })

  it('never removes live entries, however many there are', async () => {
    const clock = createFakeClock()
    const kv = createMemoryKv({ now: clock.now })
    for (let i = 0; i < 3000; i++) await kv.set(`live:${i}`, String(i), 60_000)
    expect(kv.size).toBe(3000)
    expect(await kv.get('live:2999')).toBe('2999')
  })
})
