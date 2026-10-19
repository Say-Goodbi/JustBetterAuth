import { describe, expect, it, vi } from 'vitest'
import { ConfigError } from '../../src/core/errors'
import { buildAuthorizationUrl } from '../../src/oauth/authorize-url'
import { verifyIdToken } from '../../src/oauth/id-token'
import { identityOf } from '../../src/oauth/provider'
import { oidc } from '../../src/providers'
import { makeIdp } from '../oauth/idp'

const ISSUER = 'https://sso.example.com/realms/dash'
const DISCOVERY = `${ISSUER}/.well-known/openid-configuration`

const document = (overrides: Record<string, unknown> = {}) => ({
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/protocol/openid-connect/auth`,
  token_endpoint: `${ISSUER}/protocol/openid-connect/token`,
  jwks_uri: `${ISSUER}/protocol/openid-connect/certs`,
  revocation_endpoint: `${ISSUER}/protocol/openid-connect/revoke`,
  code_challenge_methods_supported: ['S256', 'plain'],
  id_token_signing_alg_values_supported: ['RS256', 'HS256', 'none'],
  token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
  ...overrides,
})
const serve = (body: unknown, status = 200) =>
  vi.fn(
    async (_url: string | URL | Request, _init?: RequestInit) =>
      new Response(JSON.stringify(body), { status }),
  ) as never
const make = (doc: unknown, extra: Partial<Parameters<typeof oidc>[0]> = {}, status = 200) =>
  oidc({
    id: 'sso',
    label: 'Company SSO',
    discoveryUrl: DISCOVERY,
    clientId: 'client-1',
    clientSecret: 'secret-1',
    fetch: serve(doc, status),
    ...extra,
  })

describe('oidc: discovery', () => {
  it('builds a provider from the discovery document', async () => {
    const provider = await make(document())
    expect(provider).toMatchObject({
      id: 'sso',
      label: 'Company SSO',
      token: {
        url: `${ISSUER}/protocol/openid-connect/token`,
        authMethod: 'client_secret_basic',
        sendSecret: true,
      },
    })
    expect(provider.identity).toMatchObject({
      kind: 'oidc',
      jwksUri: `${ISSUER}/protocol/openid-connect/certs`,
      issuer: ISSUER,
    })
    const url = buildAuthorizationUrl({
      provider,
      redirectUri: 'https://app.example.com/cb',
      state: 's'.repeat(43),
      codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      nonce: 'n',
      intent: 'login',
      selectAccount: true,
      offline: false,
      loginHint: 'ada@example.com',
    })
    expect(url.origin + url.pathname).toBe(`${ISSUER}/protocol/openid-connect/auth`)
    expect(url.searchParams.get('scope')).toBe('openid email profile')
    expect(url.searchParams.get('prompt')).toBe('select_account')
    expect(url.searchParams.get('code_challenge_method')).toBe('S256')
  })

  it('keeps only the asymmetric algorithms the issuer lists (never none, never HS*)', async () => {
    const provider = await make(document())
    expect(provider.identity.kind === 'oidc' && provider.identity.algorithms).toEqual(['RS256'])
  })

  it('defaults to RS256 when the issuer does not list algorithms, and picks the best client authentication', async () => {
    const {
      id_token_signing_alg_values_supported: _a,
      token_endpoint_auth_methods_supported: _b,
      ...bare
    } = document()
    const provider = await make(bare)
    expect(provider.identity.kind === 'oidc' && provider.identity.algorithms).toEqual(['RS256'])
    expect(provider.token.authMethod).toBe('client_secret_basic')
    expect(
      (await make(document({ token_endpoint_auth_methods_supported: ['client_secret_post'] })))
        .token.authMethod,
    ).toBe('client_secret_post')
  })

  it('refuses an issuer that cannot do what this library never skips', async () => {
    const cases: Array<[string, unknown]> = [
      ['no PKCE S256', document({ code_challenge_methods_supported: ['plain'] })],
      ['no PKCE at all', (({ code_challenge_methods_supported: _x, ...rest }) => rest)(document())],
      [
        'only symmetric algorithms',
        document({ id_token_signing_alg_values_supported: ['HS256', 'none'] }),
      ],
      [
        'no usable client authentication',
        document({ token_endpoint_auth_methods_supported: ['private_key_jwt', 'none'] }),
      ],
      ['a different issuer', document({ issuer: 'https://evil.example/realms/dash' })],
      ['an http endpoint', document({ token_endpoint: 'http://sso.example.com/token' })],
      ['missing endpoints', { issuer: ISSUER }],
      ['garbage', 'not an object'],
    ]
    for (const [name, doc] of cases)
      await expect(make(doc), name).rejects.toBeInstanceOf(ConfigError)
  })

  it('refuses a bad discovery URL, a failing fetch and a non-200 answer, without leaking the secret', async () => {
    await expect(
      oidc({
        id: 'sso',
        label: 'x',
        discoveryUrl: 'http://sso.example.com/.well-known/openid-configuration',
        clientId: 'c',
        clientSecret: 's',
      }),
    ).rejects.toBeInstanceOf(ConfigError)
    await expect(make(document(), {}, 404)).rejects.toBeInstanceOf(ConfigError)
    const failing = (async () => {
      throw new TypeError('connect ECONNREFUSED secret-1')
    }) as never
    const error = (await oidc({
      id: 'sso',
      label: 'x',
      discoveryUrl: DISCOVERY,
      clientId: 'c',
      clientSecret: 'secret-1',
      fetch: failing,
    }).catch((e: unknown) => e)) as Error
    expect(error).toBeInstanceOf(ConfigError)
    expect(error.message).not.toContain('secret-1')
    await expect(make(document(), { id: 'Bad Id' })).rejects.toBeInstanceOf(ConfigError)
  })

  it('validates the claim name that identifies the account', async () => {
    for (const accountIdClaim of ['', 'a b', 'x'.repeat(65), '<script>']) {
      await expect(make(document(), { accountIdClaim }), accountIdClaim).rejects.toBeInstanceOf(
        ConfigError,
      )
    }
  })
})

describe('oidc: identity', () => {
  it('uses sub by default and a configured claim otherwise', async () => {
    const claims = {
      sub: 'kc-1',
      oid: 'obj-9',
      email: 'ada@example.com',
      email_verified: true,
      name: 'Ada',
    }
    expect(identityOf(await make(document()), claims)).toMatchObject({
      accountId: 'kc-1',
      email: 'ada@example.com',
      emailVerified: true,
    })
    expect(identityOf(await make(document(), { accountIdClaim: 'oid' }), claims).accountId).toBe(
      'obj-9',
    )
    expect(
      identityOf(await make(document(), { accountIdClaim: 'missing' }), claims).accountId,
    ).toBe('')
  })

  it("trusts the email on email_verified === true, or by the app's own rule", async () => {
    const provider = await make(document())
    for (const [verified, trusted] of [
      [true, true],
      [false, false],
      ['true', false],
      [undefined, false],
    ] as const) {
      expect(provider.emailTrust({ sub: 'x', email: 'a@b.co', email_verified: verified })).toBe(
        trusted,
      )
    }
    const custom = await make(document(), {
      emailTrust: (claims) => String(claims.email).endsWith('@example.com'),
    })
    expect(custom.emailTrust({ sub: 'x', email: 'ada@example.com' })).toBe(true)
    expect(custom.emailTrust({ sub: 'x', email: 'ada@evil.com' })).toBe(false)
    expect(custom.emailTrust({ sub: 'x' })).toBe(false)
    const always = await make(document(), { emailTrust: () => true })
    expect(always.emailTrust({ sub: 'x' })).toBe(false) // no email, nothing to trust
  })

  it('verifies an id_token from the discovered issuer and keys', async () => {
    const provider = await make(document())
    const idp = await makeIdp()
    const good = await idp.sign({ iss: ISSUER, aud: 'client-1' })
    await expect(verifyIdToken({ ...idp.input(good), provider })).resolves.toBeDefined()
    expect(idp.fetches).toEqual([`${ISSUER}/protocol/openid-connect/certs`])
    const bad = await idp.sign({ iss: 'https://other.example', aud: 'client-1' })
    await expect(verifyIdToken({ ...idp.input(bad), provider })).rejects.toMatchObject({
      details: { reason: 'issuer' },
    })
  })
})

describe('oidc: revocation', () => {
  it('uses the discovered endpoint with the token type hint and the client authentication', async () => {
    const provider = await make(document())
    const request = provider.revoke!.buildRequest('tok', 'refresh', provider)
    expect(provider.revoke!.url).toBe(`${ISSUER}/protocol/openid-connect/revoke`)
    expect(Object.fromEntries(request.body as URLSearchParams)).toEqual({
      token: 'tok',
      token_type_hint: 'refresh_token',
    })
    expect((request.headers as Record<string, string>).authorization).toBe(
      `Basic ${btoa('client-1:secret-1')}`,
    )

    const post = await make(
      document({ token_endpoint_auth_methods_supported: ['client_secret_post'] }),
    )
    const body = Object.fromEntries(
      post.revoke!.buildRequest('tok', 'access', post).body as URLSearchParams,
    )
    expect(body).toMatchObject({
      token_type_hint: 'access_token',
      client_id: 'client-1',
      client_secret: 'secret-1',
    })
  })

  it('has none when the issuer advertises none', async () => {
    const { revocation_endpoint: _r, ...without } = document()
    expect((await make(without)).revoke).toBeUndefined()
  })
})
