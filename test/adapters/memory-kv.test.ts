import { describe, expect, it } from 'vitest'
import { createMemoryKv } from '../../src/adapters/memory/kv'
import { createFakeClock } from '../../src/testing/clock'
import { runKvConformance } from '../../src/testing/kv-conformance'

runKvConformance('memory', async () => {
  const clock = createFakeClock()
  return { kv: createMemoryKv({ now: clock.now }), advance: async (ms) => clock.advance(ms) }
})

describe('memory kv specifics', () => {
  it('treats a key as expired at exactly its expiry instant', async () => {
    const clock = createFakeClock()
    const kv = createMemoryKv({ now: clock.now })
    await kv.set('k', 'v', 100)
    clock.advance(99)
    expect(await kv.get('k')).toBe('v')
    clock.advance(1)
    expect(await kv.get('k')).toBeNull()
  })
})
