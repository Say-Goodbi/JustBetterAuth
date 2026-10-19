import { describe, expect, it } from 'vitest'
import { ConfigError } from '../../src/core/errors'
import { assertValidProvider, identityOf } from '../../src/oauth/provider'
import { makeProvider } from './fixtures'

describe('assertValidProvider', () => {
  it('accepts a sound definition', () => {
    expect(() => assertValidProvider(makeProvider())).not.toThrow()
  })

  it('refuses definitions that weaken a rule', () => {
    const cases: Array<Parameters<typeof makeProvider>[0]> = [
      { id: 'Bad Id' },
      { client: { id: '', secret: 's' } },
      { client: { id: 'c', secret: '' } },
      { authorization: { url: 'http://idp.example/authorize', defaultScopes: [] } },
      {
        token: {
          url: 'http://idp.example/token',
          authMethod: 'client_secret_post',
          sendSecret: true,
        },
      },
      {
        identity: {
          kind: 'oidc',
          jwksUri: 'http://idp.example/jwks',
          algorithms: ['RS256'],
          issuer: 'x',
        },
      },
      {
        identity: {
          kind: 'oidc',
          jwksUri: 'https://idp.example/jwks',
          algorithms: [],
          issuer: 'x',
        },
      },
      {
        identity: {
          kind: 'oidc',
          jwksUri: 'https://idp.example/jwks',
          algorithms: ['none'],
          issuer: 'x',
        },
      },
      {
        identity: {
          kind: 'oidc',
          jwksUri: 'https://idp.example/jwks',
          algorithms: ['RS256', 'HS256'],
          issuer: 'x',
        },
      },
    ]
    for (const overrides of cases) {
      expect(() => assertValidProvider(makeProvider(overrides)), JSON.stringify(overrides)).toThrow(
        ConfigError,
      )
    }
  })

  it('names the provider and never the secret', () => {
    try {
      assertValidProvider(
        makeProvider({
          id: 'acme',
          identity: { kind: 'oidc', jwksUri: 'https://x/jwks', algorithms: ['none'], issuer: 'x' },
        }),
      )
    } catch (error) {
      expect((error as Error).message).toContain('"acme"')
      expect((error as Error).message).not.toContain('secret-1')
    }
  })
})

describe('identityOf', () => {
  it('takes emailVerified from the trust rule, whatever toIdentity says', () => {
    const provider = makeProvider({
      toIdentity: () =>
        ({ accountId: '1', email: 'a@b.co', profile: {}, emailVerified: true }) as never,
      emailTrust: () => false,
    })
    expect(identityOf(provider, {}).emailVerified).toBe(false)
  })
})
