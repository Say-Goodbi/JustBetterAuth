import { systemClock, type Clock } from '../../core/clock'
import type { Kv } from '../../kv/types'

interface Entry {
  value: string
  expiresAt: number
}

/** The in-memory Kv, plus a read-only entry count (useful in tests). */
export type MemoryKv = Kv & { readonly size: number }

const MIN_WRITES_BETWEEN_SWEEPS = 1000

/**
 * In-process Kv for tests and single-instance setups. Expired entries are dropped lazily when
 * read, and swept in bulk every `max(1000, live entries)` writes, so keys that are never read
 * again (one rate-limit key per client and window) cannot grow memory without bound while the
 * cost of sweeping stays amortized O(1) per write.
 */
export function createMemoryKv(options: { now?: Clock } = {}): MemoryKv {
  const now = options.now ?? systemClock
  const entries = new Map<string, Entry>()
  let writesUntilSweep = MIN_WRITES_BETWEEN_SWEEPS

  const live = (key: string): Entry | undefined => {
    const entry = entries.get(key)
    if (!entry) return undefined
    if (entry.expiresAt <= now().getTime()) {
      entries.delete(key)
      return undefined
    }
    return entry
  }

  /** Called on every write that creates or replaces an entry. */
  const countWrite = () => {
    if (--writesUntilSweep > 0) return
    const current = now().getTime()
    for (const [key, entry] of entries) if (entry.expiresAt <= current) entries.delete(key)
    writesUntilSweep = Math.max(MIN_WRITES_BETWEEN_SWEEPS, entries.size)
  }

  return {
    volatile: true,
    get size() {
      return entries.size
    },
    async get(key) {
      return live(key)?.value ?? null
    },
    async set(key, value, ttlMs) {
      entries.set(key, { value, expiresAt: now().getTime() + ttlMs })
      countWrite()
    },
    async getDel(key) {
      const entry = live(key)
      entries.delete(key)
      return entry?.value ?? null
    },
    async setNx(key, value, ttlMs) {
      if (live(key)) return false
      entries.set(key, { value, expiresAt: now().getTime() + ttlMs })
      countWrite()
      return true
    },
    async incr(key, ttlMs) {
      const entry = live(key)
      if (!entry) {
        entries.set(key, { value: '1', expiresAt: now().getTime() + ttlMs })
        countWrite()
        return 1
      }
      const next = Number(entry.value) + 1
      entry.value = String(next)
      return next
    },
    async del(key) {
      entries.delete(key)
    },
    async delIfEquals(key, value) {
      const entry = live(key)
      if (!entry || entry.value !== value) return false
      entries.delete(key)
      return true
    },
  }
}
