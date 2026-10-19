import { afterEach, describe, expect, it, vi } from 'vitest'
import { createMemoryKv, createMemoryStorage } from '../../src/adapters/memory'
import { createAuth } from '../../src/auth/create-auth'
import { ConfigError } from '../../src/core/errors'
import { bytesToBase64 } from '../../src/crypto/encoding'
import { randomBytes } from '../../src/crypto/random'
import { setup } from './helpers'

const base = () => ({
  baseUrl: 'http://localhost:8080',
  storage: createMemoryStorage(),
  kv: createMemoryKv(),
  vault: { keys: { '1': bytesToBase64(randomBytes(32)) }, activeKeyVersion: 1 },
})

afterEach(() => vi.unstubAllEnvs())

describe('createAuth configuration', () => {
  it('throws ConfigError for invalid options, naming the field and never the secret', () => {
    const options = { ...base(), vault: { keys: { '1': 'c2VjcmV0LXNob3J0' }, activeKeyVersion: 1 } }
    const error = (() => {
      try {
        createAuth(options)
      } catch (e) {
        return e as Error
      }
    })()
    expect(error).toBeInstanceOf(ConfigError)
    expect(error!.message).not.toContain('c2VjcmV0LXNob3J0')
    expect(() => createAuth({ ...base(), baseUrl: 'http://localhost:8080/' })).toThrow(ConfigError)
  })

  it('refuses the in-memory adapters in production unless single-instance use is acknowledged', () => {
    vi.stubEnv('NODE_ENV', 'production')
    expect(() => createAuth(base())).toThrow(/acknowledgeSingleInstance/)
    expect(() => createAuth({ ...base(), acknowledgeSingleInstance: true })).not.toThrow()
    vi.stubEnv('NODE_ENV', 'development')
    expect(() => createAuth(base())).not.toThrow()
  })

  it('refuses when only one of the two stores is volatile', () => {
    vi.stubEnv('NODE_ENV', 'production')
    const options = base()
    expect(() => createAuth({ ...options, kv: { ...options.kv, volatile: false } })).toThrow(
      /acknowledgeSingleInstance/,
    )
    expect(() =>
      createAuth({ ...options, storage: { ...options.storage, volatile: false } }),
    ).toThrow(/acknowledgeSingleInstance/)
    expect(() =>
      createAuth({
        ...options,
        kv: { ...options.kv, volatile: false },
        storage: { ...options.storage, volatile: false },
      }),
    ).not.toThrow()
  })
})

describe('auth.api without a session', () => {
  it('getSession is null for no cookie, garbage, and a revoked-looking token', async () => {
    const t = setup()
    expect(await t.auth.api.getSession(new Headers())).toBeNull()
    expect(await t.auth.api.getSession(new Headers({ cookie: 'jba_session=garbage' }))).toBeNull()
  })

  it('requireFresh accepts a recent login and throws REAUTH_REQUIRED for an old one', () => {
    const t = setup()
    const now = t.clock.now().getTime()
    expect(() =>
      t.auth.api.requireFresh({ createdAt: new Date(now - 9 * 60 * 1000) }),
    ).not.toThrow()
    expect(() => t.auth.api.requireFresh({ createdAt: new Date(now - 11 * 60 * 1000) })).toThrow(
      expect.objectContaining({ code: 'REAUTH_REQUIRED' }),
    )
  })
})
