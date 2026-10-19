import { describe, expect, it } from 'vitest'
import { assertSafeTestTargets } from './integration/guards'

// Final review, Important finding 3. The integration suite creates databases and runs FLUSHDB. These
// rules keep it from ever being pointed at something that is not a disposable local service.
const pg = 'postgres://dashboard:dashboard@127.0.0.1:55432/dashboard'
const redis = 'redis://127.0.0.1:56379/15'

describe('assertSafeTestTargets', () => {
  it('accepts the loopback services from docker-compose.test.yml', () => {
    expect(() => assertSafeTestTargets({ adminUrl: pg, redisUrl: redis })).not.toThrow()
    expect(() =>
      assertSafeTestTargets({ adminUrl: pg.replace('127.0.0.1', 'localhost'), redisUrl: redis }),
    ).not.toThrow()
    expect(() =>
      assertSafeTestTargets({
        adminUrl: pg.replace('127.0.0.1', '[::1]'),
        redisUrl: redis.replace('127.0.0.1', '[::1]'),
      }),
    ).not.toThrow()
  })

  it.each([
    [
      'a production-looking Postgres host',
      { adminUrl: 'postgres://u:p@db.prod.example.com:5432/app', redisUrl: redis },
    ],
    [
      'a remote Redis host that also ends in /15',
      { adminUrl: pg, redisUrl: 'redis://cache.prod.example.com:6379/15' },
    ],
    ['a Redis URL on the private network', { adminUrl: pg, redisUrl: 'redis://10.0.0.5:6379/15' }],
    ['a look-alike hostname', { adminUrl: pg, redisUrl: 'redis://127.0.0.1.evil.com:6379/15' }],
  ])('refuses %s unless remote targets are explicitly allowed', (_name, targets) => {
    expect(() => assertSafeTestTargets(targets)).toThrow(/loopback|TEST_ALLOW_REMOTE/)
    expect(() => assertSafeTestTargets({ ...targets, allowRemote: true })).not.toThrow()
  })

  it.each([
    ['logical database 0', 'redis://127.0.0.1:56379/0'],
    ['no database in the path', 'redis://127.0.0.1:56379'],
    ['database 1', 'redis://127.0.0.1:56379/1'],
    ['a ?db= parameter that could override the path', 'redis://127.0.0.1:56379/15?db=0'],
    ['a ?db= parameter that agrees with the path', 'redis://127.0.0.1:56379/15?db=15'],
  ])('always refuses %s, even with remote targets allowed', (_name, redisUrl) => {
    expect(() => assertSafeTestTargets({ adminUrl: pg, redisUrl, allowRemote: true })).toThrow(
      /logical database 15/,
    )
  })

  it('refuses unsupported protocols and malformed URLs', () => {
    expect(() =>
      assertSafeTestTargets({ adminUrl: 'mysql://127.0.0.1/x', redisUrl: redis }),
    ).toThrow(/postgres/)
    expect(() =>
      assertSafeTestTargets({ adminUrl: pg, redisUrl: 'http://127.0.0.1:56379/15' }),
    ).toThrow(/redis/)
    expect(() => assertSafeTestTargets({ adminUrl: 'not a url', redisUrl: redis })).toThrow()
  })
})
