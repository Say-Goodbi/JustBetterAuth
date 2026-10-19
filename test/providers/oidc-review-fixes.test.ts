import { describe, expect, it, vi } from 'vitest'
import { ConfigError } from '../../src/core/errors'
import { identityOf } from '../../src/oauth/provider'
import { oidc, spotify } from '../../src/providers'

const BASE = 'https://t.auth0.com'
const document = (overrides: Record<string, unknown> = {}, issuer = BASE) => ({
  issuer,
  authorization_endpoint: `${BASE}/authorize`,
  token_endpoint: `${BASE}/oauth/token`,
  jwks_uri: `${BASE}/.well-known/jwks.json`,
  code_challenge_methods_supported: ['S256'],
  ...overrides,
})
const make = (
  doc: unknown,
  discoveryUrl = `${BASE}/.well-known/openid-configuration`,
  extra: Partial<Parameters<typeof oidc>[0]> = {},
) =>
  oidc({
    id: 'sso',
    label: 'SSO',
    discoveryUrl,
    clientId: 'c',
    clientSecret: 's',
    fetch: vi.fn(async () => new Response(JSON.stringify(doc))) as never,
    ...extra,
  })

describe('oidc issuer forms (review fixes)', () => {
  it('accepts the trailing-slash issuer that Auth0 uses, and keeps it exactly as the id_token will carry it', async () => {
    const provider = await make(document({}, `${BASE}/`))
    expect(provider.identity.kind === 'oidc' && provider.identity.issuer).toBe(`${BASE}/`)
    expect(provider.authorization.issuer).toBe(`${BASE}/`)
  })

  it('accepts an issuer with a path, with or without the slash, and refuses look-alikes', async () => {
    const path = 'https://sso.example.com/realms/dash'
    const at = (issuer: string) =>
      make(document({}, issuer), `${path}/.well-known/openid-configuration`)
    await expect(at(path)).resolves.toBeDefined()
    await expect(at(`${path}/`)).resolves.toBeDefined()
    for (const issuer of [
      `${path}//`,
      `${path}/x`,
      'https://sso.example.com/realms/DASH',
      'https://sso.example.com/realms',
      'https://sso.example.com:443/realms/dash2',
    ]) {
      await expect(at(issuer), issuer).rejects.toBeInstanceOf(ConfigError)
    }
  })
})

describe('oidc discovery fields (review fixes)', () => {
  it('refuses an http endpoint among any of the endpoints', async () => {
    for (const field of [
      'authorization_endpoint',
      'token_endpoint',
      'jwks_uri',
      'revocation_endpoint',
    ]) {
      await expect(
        make(document({ [field]: 'http://idp.example/x' })),
        field,
      ).rejects.toBeInstanceOf(ConfigError)
    }
  })

  it('tolerates null in optional fields instead of calling the whole document invalid', async () => {
    const provider = await make(
      document({
        revocation_endpoint: null,
        scopes_supported: null,
        id_token_signing_alg_values_supported: null,
        token_endpoint_auth_methods_supported: null,
      }),
    )
    expect(provider.revoke).toBeUndefined()
    expect(provider.identity.kind === 'oidc' && provider.identity.algorithms).toEqual(['RS256'])
  })
})

describe('oidc account id claim (review fixes)', () => {
  it('refuses claims a user or an administrator can change', async () => {
    for (const accountIdClaim of [
      'email',
      'preferred_username',
      'name',
      'nickname',
      'given_name',
      'family_name',
    ]) {
      await expect(
        make(document(), undefined, { accountIdClaim }),
        accountIdClaim,
      ).rejects.toBeInstanceOf(ConfigError)
    }
    await expect(make(document(), undefined, { accountIdClaim: 'uid' })).resolves.toBeDefined()
  })

  it('takes strings and safe integers, and nothing that JSON has already rounded', async () => {
    const provider = await make(document(), undefined, { accountIdClaim: 'uid' })
    expect(identityOf(provider, { sub: 'x', uid: 'abc-1' }).accountId).toBe('abc-1')
    expect(identityOf(provider, { sub: 'x', uid: 12345 }).accountId).toBe('12345')
    for (const uid of [9007199254740993, 1e21, 1.5, -1.5, NaN, true, null, {}, [1]]) {
      expect(identityOf(provider, { sub: 'x', uid }).accountId, String(uid)).toBe('')
    }
  })
})

describe('oidc email trust override (review fixes)', () => {
  it('a throwing rule means "not trusted", not an error in the middle of a sign-in', async () => {
    const provider = await make(document(), undefined, {
      emailTrust: () => {
        throw new Error('boom')
      },
    })
    expect(provider.emailTrust({ sub: 'x', email: 'a@b.co' })).toBe(false)
  })
})

describe('spotify (review fixes)', () => {
  it('does not assume refresh tokens always rotate', () => {
    expect(spotify({ clientId: 'c', clientSecret: 's' }).refresh.rotation).toBe('sometimes')
  })

  it('accepts a profile whose image entry has no url', async () => {
    const provider = spotify({ clientId: 'c', clientSecret: 's' })
    if (provider.identity.kind !== 'userinfo') throw new Error('userinfo expected')
    const http = (async () =>
      new Response(JSON.stringify({ id: 'u', images: [{ url: null }] }))) as never
    const raw = await provider.identity.fetch({ accessToken: 't', scopes: [] }, http)
    expect(identityOf(provider, raw)).toEqual({ accountId: 'u', emailVerified: false, profile: {} })
  })
})
