import { describe, expect, it } from 'vitest'
import { resolveConfig } from '../../src/core/config'
import { ConfigError } from '../../src/core/errors'
import { bytesToBase64 } from '../../src/crypto/encoding'
import { randomBytes } from '../../src/crypto/random'

const key = bytesToBase64(randomBytes(32))
const valid = {
  baseUrl: 'http://127.0.0.1:8080',
  vault: { keys: { '1': key }, activeKeyVersion: 1 },
}

describe('resolveConfig', () => {
  it('applies defaults', () => {
    const config = resolveConfig(valid)
    expect(config.basePath).toBe('/api/auth')
    expect(config.session).toEqual({
      idleTtlSeconds: 604800,
      absoluteTtlSeconds: 2592000,
      freshSeconds: 600,
      cookieName: 'jba_session',
      sameSite: 'lax',
      cookieDomain: undefined,
      maxPerUser: undefined,
    })
    expect(config.signUp).toEqual({ enabled: true })
    expect(config.accountLinking).toEqual({ enabled: true })
    expect(config.twoFactor).toMatchObject({ enabled: true, backupCodeCount: 10 })
    expect(config.emailPassword).toMatchObject({
      enabled: true,
      requireEmailVerification: true,
      minPasswordLength: 10,
      maxPasswordLength: 128,
      breachedPasswordCheck: 'hibp',
    })
    expect(config.secureCookies).toBe(false)
    expect(config.trustedOrigins).toEqual(['http://127.0.0.1:8080'])
  })

  it('prefixes the cookie with __Host- and sets Secure on https', () => {
    const config = resolveConfig({ ...valid, baseUrl: 'https://dash.example.com' })
    expect(config.secureCookies).toBe(true)
    expect(config.session.cookieName).toBe('__Host-jba_session')
  })

  it('rejects a __Host- cookie name on http', () => {
    expect(() => resolveConfig({ ...valid, session: { cookieName: '__Host-x' } })).toThrow(
      ConfigError,
    )
  })

  it('merges trustedOrigins with baseUrl without duplicates', () => {
    const config = resolveConfig({
      ...valid,
      trustedOrigins: ['https://admin.example.com', 'http://127.0.0.1:8080'],
    })
    expect(config.trustedOrigins).toEqual(['http://127.0.0.1:8080', 'https://admin.example.com'])
  })

  it('exposes a working sealer', async () => {
    const config = resolveConfig(valid)
    const sealed = await config.sealer.seal({ rowId: 'r', column: 'access', plaintext: 'x' })
    expect(await config.sealer.open({ rowId: 'r', column: 'access', ...sealed })).toBe('x')
  })

  it.each([
    ['baseUrl with a path', { baseUrl: 'https://example.com/app' }],
    ['baseUrl with a trailing slash', { baseUrl: 'https://example.com/' }],
    ['baseUrl that is not a URL', { baseUrl: 'example.com' }],
    ['basePath without a leading slash', { basePath: 'api/auth' }],
    ['basePath with a trailing slash', { basePath: '/api/auth/' }],
    ['a trusted origin with a path', { trustedOrigins: ['https://a.com/x'] }],
    ['absolute ttl below idle ttl', { session: { idleTtlSeconds: 1000, absoluteTtlSeconds: 500 } }],
    ['password max below min', { emailPassword: { minPasswordLength: 20, maxPasswordLength: 10 } }],
    ['breached check set to true', { emailPassword: { breachedPasswordCheck: true } }],
    ['an unknown option (typo)', { sesion: {} }],
    [
      'a short vault key',
      { vault: { keys: { '1': bytesToBase64(randomBytes(8)) }, activeKeyVersion: 1 } },
    ],
    [
      'an active key version that is missing',
      { vault: { keys: { '1': key }, activeKeyVersion: 3 } },
    ],
  ])('throws ConfigError for %s', (_name, override) => {
    expect(() => resolveConfig({ ...valid, ...override })).toThrow(ConfigError)
  })

  it('lists every problem and never echoes the key', () => {
    try {
      resolveConfig({ baseUrl: 'nope', vault: { keys: { '1': key }, activeKeyVersion: 'x' } })
      expect.unreachable()
    } catch (error) {
      const message = (error as Error).message
      expect(message).toContain('baseUrl')
      expect(message).toContain('vault.activeKeyVersion')
      expect(message).not.toContain(key)
    }
  })
})

describe('resolveConfig: request-handling options', () => {
  const base = {
    baseUrl: 'https://app.example.com',
    vault: { keys: { 1: Buffer.alloc(32, 1).toString('base64') }, activeKeyVersion: 1 },
  }

  it('defaults: no forwarded header is trusted, pages and verification TTL are set', () => {
    const config = resolveConfig(base)
    expect(config.ipHeader).toBeUndefined()
    expect(config.acknowledgeSingleInstance).toBe(false)
    expect(config.pages.verifyEmail).toBe('/verify-email')
    expect(config.emailPassword.verificationTtlSeconds).toBe(86400)
  })

  it('lower-cases the ip header name and requires at least one trusted proxy', () => {
    expect(
      resolveConfig({ ...base, ipHeader: { name: 'X-Forwarded-For', trustedProxies: 1 } }).ipHeader,
    ).toEqual({ name: 'x-forwarded-for', trustedProxies: 1 })
    expect(() =>
      resolveConfig({ ...base, ipHeader: { name: 'x-real-ip', trustedProxies: 0 } }),
    ).toThrow(ConfigError)
    expect(() =>
      resolveConfig({ ...base, ipHeader: { name: 'bad header', trustedProxies: 1 } }),
    ).toThrow(ConfigError)
  })

  it('rejects page paths that are not absolute paths', () => {
    expect(() => resolveConfig({ ...base, pages: { verifyEmail: 'https://evil.com/x' } })).toThrow(
      ConfigError,
    )
    expect(() => resolveConfig({ ...base, pages: { verifyEmail: '//evil' } })).toThrow(ConfigError)
    expect(() => resolveConfig({ ...base, pages: { verifyEmail: '/ok/page' } })).not.toThrow()
  })
})

describe('resolveConfig: password reset options', () => {
  const base = {
    baseUrl: 'https://app.example.com',
    vault: { keys: { 1: Buffer.alloc(32, 1).toString('base64') }, activeKeyVersion: 1 },
  }

  it('defaults the reset page and a one hour link lifetime', () => {
    const config = resolveConfig(base)
    expect(config.pages.resetPassword).toBe('/reset-password')
    expect(config.emailPassword.resetTtlSeconds).toBe(3600)
  })

  it('applies the same path rule to the reset page and a minimum lifetime', () => {
    expect(() => resolveConfig({ ...base, pages: { resetPassword: '//evil' } })).toThrow(
      ConfigError,
    )
    expect(() => resolveConfig({ ...base, emailPassword: { resetTtlSeconds: 10 } })).toThrow(
      ConfigError,
    )
  })
})
