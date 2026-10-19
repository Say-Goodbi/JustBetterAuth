import { describe, expect, it } from 'vitest'
import { createMemoryKv, createMemoryStorage } from '../../src/adapters/memory'
import { createAuth } from '../../src/auth/create-auth'
import { toPublicAccount } from '../../src/auth/views'
import { resolveConfig } from '../../src/core/config'
import { AuthError, ConfigError } from '../../src/core/errors'
import { bytesToBase64 } from '../../src/crypto/encoding'
import { randomBytes } from '../../src/crypto/random'
import { makeAccount, makeUser } from '../../src/testing'
import { google } from '../../src/providers'
import { makeProvider } from '../oauth/fixtures'

const base = () => ({
  baseUrl: 'http://localhost:8080',
  storage: createMemoryStorage(),
  kv: createMemoryKv(),
  vault: { keys: { '1': bytesToBase64(randomBytes(32)) }, activeKeyVersion: 1 },
})

describe('configuring OAuth providers', () => {
  it('accepts several providers', () => {
    expect(() =>
      createAuth({
        ...base(),
        providers: [google({ clientId: 'a', clientSecret: 'b' }), makeProvider()],
      }),
    ).not.toThrow()
  })

  it('refuses a duplicate provider id', () => {
    expect(() => createAuth({ ...base(), providers: [makeProvider(), makeProvider()] })).toThrow(
      /duplicate provider id "acme"/,
    )
  })

  it('refuses a provider that weakens a rule, naming it and not its secret', () => {
    const weak = makeProvider({
      token: {
        url: 'http://idp.example/token',
        authMethod: 'client_secret_post',
        sendSecret: true,
      },
    })
    const error = (() => {
      try {
        createAuth({ ...base(), providers: [weak] })
      } catch (e) {
        return e as Error
      }
    })()
    expect(error).toBeInstanceOf(ConfigError)
    expect(error!.message).toContain('"acme"')
    expect(error!.message).not.toContain('secret-1')
  })

  it('defaults the error page and applies the usual path rule', () => {
    const vault = base().vault
    expect(resolveConfig({ baseUrl: 'http://localhost:8080', vault }).pages.error).toBe(
      '/auth-error',
    )
    expect(() =>
      resolveConfig({ baseUrl: 'http://localhost:8080', vault, pages: { error: '//evil' } }),
    ).toThrow(ConfigError)
  })
})

describe('public views', () => {
  it('a public account never carries tokens', () => {
    const account = makeAccount(makeUser().id, {
      accessTokenEnc: new Uint8Array([1, 2, 3]),
      refreshTokenEnc: new Uint8Array([4]),
    })
    const view = toPublicAccount(account)
    expect(Object.keys(view).sort()).toEqual([
      'createdAt',
      'email',
      'id',
      'isLoginIdentity',
      'label',
      'lastRefreshedAt',
      'provider',
      'providerAccountId',
      'scopes',
      'status',
    ])
    expect(JSON.stringify(view)).not.toMatch(/Enc|encKeyVersion/)
  })

  it('SIGN_IN_REFUSED is a 403 with a fixed message', () => {
    const error = new AuthError('SIGN_IN_REFUSED')
    expect(error.status).toBe(403)
    expect(error.message).toBe('Signing in with this account is not allowed.')
  })
})
