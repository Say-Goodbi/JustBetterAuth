import type { Redis } from 'ioredis'
import type { Kv } from '../../kv/types'

export interface RedisKvOptions {
  /**
   * Prepended to every key so JustBetterAuth shares a Redis with other things without collisions.
   * Default `jba:`.
   */
  prefix?: string
}

// INCR and, only when the key was just created (value 1), set its TTL: the window is fixed from
// the first hit and later hits do not extend it. One script, so nothing can happen in between.
const INCR_WITH_TTL = `
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
return count
`

// Delete only if the value still equals ours: releasing a lock must not release someone else's.
const DELETE_IF_EQUALS = `
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
`

function assertTtl(ttlMs: number): void {
  // Redis rejects PX 0 and fractions; fail the same way on every adapter, before the network.
  if (!Number.isInteger(ttlMs) || ttlMs < 1)
    throw new RangeError('ttlMs must be a positive integer')
}

/** Kv on Redis 6.2+ (needs GETDEL), through an ioredis client you own and close. */
export function redisKv(client: Redis, options: RedisKvOptions = {}): Kv {
  const prefix = options.prefix ?? 'jba:'
  const key = (name: string) => `${prefix}${name}`

  return {
    get: (name) => client.get(key(name)),

    async set(name, value, ttlMs) {
      assertTtl(ttlMs)
      await client.set(key(name), value, 'PX', ttlMs)
    },

    getDel: (name) => client.getdel(key(name)),

    async setNx(name, value, ttlMs) {
      assertTtl(ttlMs)
      return (await client.set(key(name), value, 'PX', ttlMs, 'NX')) === 'OK'
    },

    async incr(name, ttlMs) {
      assertTtl(ttlMs)
      return Number(await client.eval(INCR_WITH_TTL, 1, key(name), ttlMs))
    },

    async del(name) {
      await client.del(key(name))
    },

    async delIfEquals(name, value) {
      return Number(await client.eval(DELETE_IF_EQUALS, 1, key(name), value)) === 1
    },
  }
}
