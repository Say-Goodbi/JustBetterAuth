/**
 * Ephemeral key-value store with TTLs: OAuth flow state, refresh locks, rate-limit
 * counters, MFA challenges. Values are strings (callers store JSON validated by Zod).
 * Everything here must be atomic: implementations map to single Redis commands.
 */
export interface Kv {
  /** True for stores that lose their data on restart or cannot be shared (the in-memory one). */
  readonly volatile?: boolean
  get(key: string): Promise<string | null>
  set(key: string, value: string, ttlMs: number): Promise<void>
  /** Read and delete in one atomic step (one-use values such as OAuth `state`). */
  getDel(key: string): Promise<string | null>
  /** Set only if absent. Returns whether this call created the key (locks). */
  setNx(key: string, value: string, ttlMs: number): Promise<boolean>
  /** Increment, creating the key at 1 with `ttlMs` when absent. The TTL is not extended later. */
  incr(key: string, ttlMs: number): Promise<number>
  del(key: string): Promise<void>
  /** Delete only if the stored value equals `value` (releasing a lock you still own). */
  delIfEquals(key: string, value: string): Promise<boolean>
}
