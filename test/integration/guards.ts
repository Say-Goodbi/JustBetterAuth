export interface TestTargets {
  /** Admin connection used to create and drop throwaway databases. */
  adminUrl: string
  /** Redis the tests FLUSHDB. */
  redisUrl: string
  /** Set for a disposable remote service (`TEST_ALLOW_REMOTE=1`). Never for a shared one. */
  allowRemote?: boolean
}

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]'])

/**
 * The integration suite creates databases and runs FLUSHDB. This refuses to start unless both
 * targets are what they should be, before any connection is made:
 * - Redis must select logical database 15 in the URL path, with no `?db=` parameter (a client may
 *   let the parameter override the path), whatever else is allowed;
 * - both hosts must be loopback unless remote targets are explicitly allowed.
 */
export function assertSafeTestTargets({
  adminUrl,
  redisUrl,
  allowRemote = false,
}: TestTargets): void {
  const postgres = new URL(adminUrl)
  if (postgres.protocol !== 'postgres:' && postgres.protocol !== 'postgresql:') {
    throw new Error('TEST_DATABASE_URL must be a postgres:// URL')
  }
  const redis = new URL(redisUrl)
  if (redis.protocol !== 'redis:' && redis.protocol !== 'rediss:') {
    throw new Error('TEST_REDIS_URL must be a redis:// URL')
  }
  if (redis.pathname !== '/15' || redis.searchParams.has('db')) {
    throw new Error(
      'TEST_REDIS_URL must select logical database 15 in the path and carry no ?db= parameter (the tests FLUSHDB it)',
    )
  }
  if (allowRemote) return
  for (const [name, url] of [
    ['TEST_DATABASE_URL', postgres],
    ['TEST_REDIS_URL', redis],
  ] as const) {
    if (!LOOPBACK.has(url.hostname)) {
      throw new Error(
        `${name} must point at a loopback host: the tests create databases and flush Redis. Set TEST_ALLOW_REMOTE=1 only for a disposable remote service.`,
      )
    }
  }
}
