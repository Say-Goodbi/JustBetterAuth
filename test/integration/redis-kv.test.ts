import { Redis } from 'ioredis'
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest'
import { redisKv } from '../../src/adapters/redis/kv'
import { runKvConformance } from '../../src/testing/kv-conformance'

const client = new Redis(inject('redisUrl'))

// Every flush in this file goes through here: it refuses to run unless the client really selected
// logical database 15, whatever the URL said.
const flush = async () => {
  if (client.options.db !== 15) {
    throw new Error(`refusing to FLUSHDB logical database ${client.options.db}`)
  }
  await client.flushdb()
}

beforeAll(async () => {
  await flush() // logical database 15 only: global-setup refuses any other
})

afterAll(async () => {
  await flush()
  client.disconnect()
})

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))

// The same suite the in-memory adapter passes, against real Redis. Time is real here, so `advance`
// sleeps slightly longer than asked: an expiry must be certain, never a coin toss at the boundary.
runKvConformance('redis', async () => {
  await flush()
  return { kv: redisKv(client), advance: (ms) => sleep(ms + 60) }
})

describe('redisKv specifics', () => {
  it('namespaces every key with the prefix', async () => {
    await flush()
    const kv = redisKv(client, { prefix: 'app:' })
    await kv.set('k', 'v', 5_000)
    await kv.incr('counter', 5_000)
    expect((await client.keys('*')).sort()).toEqual(['app:counter', 'app:k'])
  })

  it('keeps two prefixes apart', async () => {
    await flush()
    const a = redisKv(client, { prefix: 'a:' })
    const b = redisKv(client, { prefix: 'b:' })
    await a.set('k', 'from-a', 5_000)
    expect(await b.get('k')).toBeNull()
  })

  it('refuses a ttl Redis would reject, before touching the network', async () => {
    await flush()
    const kv = redisKv(client)
    for (const bad of [0, -5, 1.5, Number.NaN]) {
      await expect(kv.set('k', 'v', bad)).rejects.toThrow(RangeError)
      await expect(kv.setNx('k', 'v', bad)).rejects.toThrow(RangeError)
      await expect(kv.incr('k', bad)).rejects.toThrow(RangeError)
    }
    expect(await client.dbsize()).toBe(0)
  })

  it('sets a real expiry in milliseconds', async () => {
    await flush()
    const kv = redisKv(client)
    await kv.set('k', 'v', 5_000)
    const ttl = await client.pttl('jba:k')
    expect(ttl).toBeGreaterThan(4_000)
    expect(ttl).toBeLessThanOrEqual(5_000)
  })

  it('does not extend the incr window on later hits (fixed from the first)', async () => {
    await flush()
    const kv = redisKv(client)
    await kv.incr('rl', 5_000)
    await sleep(300)
    await kv.incr('rl', 5_000)
    expect(await client.pttl('jba:rl')).toBeLessThanOrEqual(4_750)
  })

  it('stores values that look like numbers, JSON and unicode as plain strings', async () => {
    await flush()
    const kv = redisKv(client)
    for (const value of ['123', '{"a":[1,2]}', 'héllo ✓ 🔐', '']) {
      await kv.set('k', value, 5_000)
      expect(await kv.get('k')).toBe(value)
    }
  })
})
