import { describe, expect, it, vi } from 'vitest'
import { ConfigError } from '../../src/core/errors'
import { buildAuthorizationUrl } from '../../src/oauth/authorize-url'
import { verifyIdToken } from '../../src/oauth/id-token'
import { identityOf } from '../../src/oauth/provider'
import { refreshAccessToken } from '../../src/oauth/refresh'
import { microsoft } from '../../src/providers'
import { makeIdp } from '../oauth/idp'

const TID = '72f988bf-86f1-41af-91ab-2d7cd011db47'
const OID = '0a1b2c3d-1111-2222-3333-444455556666'
const PERSONAL_TID = '9188040d-6c67-4c5b-b112-36a304b66dad'
const make = (extra: Partial<Parameters<typeof microsoft>[0]> = {}) =>
  microsoft({ clientId: 'client-1', clientSecret: 'secret-1', ...extra })
const claims = (extra: Record<string, unknown> = {}) => ({
  sub: 'per-app-sub',
  tid: TID,
  oid: OID,
  iss: `https://login.microsoftonline.com/${TID}/v2.0`,
  ...extra,
})

describe('microsoft: endpoints and tenant', () => {
  it('uses the common authority by default, with the offline_access scope and the v2 endpoints', () => {
    const provider = make()
    const url = buildAuthorizationUrl({
      provider,
      redirectUri: 'http://localhost:8080/cb',
      state: 's'.repeat(43),
      codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      nonce: 'n',
      intent: 'login',
      selectAccount: false,
      offline: false,
    })
    expect(url.origin + url.pathname).toBe(
      'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
    )
    expect(url.searchParams.get('scope')).toBe('openid profile email offline_access')
    expect(provider.token.url).toBe('https://login.microsoftonline.com/common/oauth2/v2.0/token')
    expect(provider.identity.kind === 'oidc' && provider.identity.jwksUri).toBe(
      'https://login.microsoftonline.com/common/discovery/v2.0/keys',
    )
  })

  it('takes a tenant id or a domain, and adds Graph scopes, the account picker and a login hint', () => {
    const provider = make({ tenant: TID, scopes: ['Calendars.Read'] })
    const url = buildAuthorizationUrl({
      provider,
      redirectUri: 'http://localhost:8080/cb',
      state: 's'.repeat(43),
      codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      nonce: 'n',
      intent: 'link',
      selectAccount: true,
      offline: true,
      loginHint: 'ada@contoso.com',
    })
    expect(url.pathname).toBe(`/${TID}/oauth2/v2.0/authorize`)
    expect(url.searchParams.get('scope')).toBe('openid profile email offline_access Calendars.Read')
    expect(url.searchParams.get('prompt')).toBe('select_account')
    expect(url.searchParams.get('login_hint')).toBe('ada@contoso.com')
    expect(make({ tenant: 'contoso.onmicrosoft.com' }).token.url).toContain(
      '/contoso.onmicrosoft.com/',
    )
    expect(
      make({ tenant: 'organizations' }).identity.kind === 'oidc' &&
        make({ tenant: 'organizations' }).identity,
    ).toMatchObject({ jwksUri: 'https://login.microsoftonline.com/common/discovery/v2.0/keys' })
  })

  it('refuses a tenant that is not one of the allowed forms (no path tricks)', () => {
    for (const tenant of ['../evil', 'a/b', 'evil.com/x', '', 'not valid', 'x?y=1']) {
      expect(() => make({ tenant }), tenant).toThrow(ConfigError)
    }
  })
})

describe('microsoft: identity', () => {
  const provider = make()

  it('is tenant id and object id, never the per-application sub or the email', () => {
    const identity = identityOf(provider, claims({ email: 'Ada@Contoso.com', name: 'Ada' }))
    expect(identity.accountId).toBe(`${TID}:${OID}`)
    expect(
      identityOf(provider, claims({ sub: 'another-sub', email: 'someone.else@contoso.com' }))
        .accountId,
    ).toBe(`${TID}:${OID}`) // nOAuth: the email can change, the account cannot
    expect(identity).toMatchObject({
      email: 'Ada@Contoso.com',
      name: 'Ada',
      profile: { tenantId: TID },
    })
  })

  it('keeps accounts of different tenants apart, and is case-insensitive on the ids', () => {
    expect(identityOf(provider, claims({ tid: PERSONAL_TID })).accountId).toBe(
      `${PERSONAL_TID}:${OID}`,
    )
    expect(
      identityOf(provider, claims({ tid: TID.toUpperCase(), oid: OID.toUpperCase() })).accountId,
    ).toBe(`${TID}:${OID}`)
  })

  it('refuses a token without tid or oid', () => {
    for (const missing of ['tid', 'oid']) {
      const broken = { ...claims() } as Record<string, unknown>
      delete broken[missing]
      expect(() => identityOf(provider, broken), missing).toThrow(
        expect.objectContaining({ code: 'ID_TOKEN_INVALID' }),
      )
    }
  })

  it('trusts the email only with xms_edov === true (S18-style: the claim alone is not enough)', () => {
    for (const [extra, trusted] of [
      [{ email: 'a@b.co', xms_edov: true }, true],
      [{ email: 'a@b.co' }, false],
      [{ email: 'a@b.co', xms_edov: false }, false],
      [{ email: 'a@b.co', xms_edov: 'true' }, false],
      [{ email: 'a@b.co', xms_edov: 1 }, false],
      [{ xms_edov: true }, false],
      [{ preferred_username: 'a@b.co', xms_edov: true }, false],
    ] as const) {
      expect(provider.emailTrust(claims(extra)), JSON.stringify(extra)).toBe(trusted)
    }
  })

  it('does not use preferred_username as an email', () => {
    expect(
      identityOf(provider, claims({ preferred_username: 'ada@contoso.com' })).email,
    ).toBeUndefined()
  })
})

describe('microsoft: id_token issuer', () => {
  async function verify(provider: ReturnType<typeof make>, extra: Record<string, unknown>) {
    const idp = await makeIdp()
    const token = await idp.sign({ ...claims(), aud: 'client-1', ...extra })
    return verifyIdToken({ ...idp.input(token), provider })
  }

  it('accepts a token whose issuer carries its own tid, for any tenant on the common endpoint', async () => {
    await expect(verify(make(), {})).resolves.toMatchObject({ oid: OID })
    await expect(
      verify(make(), {
        tid: PERSONAL_TID,
        iss: `https://login.microsoftonline.com/${PERSONAL_TID}/v2.0`,
      }),
    ).resolves.toBeDefined()
  })

  it("rejects an issuer that does not match the token's tid, a v1 issuer and a foreign issuer", async () => {
    for (const iss of [
      `https://login.microsoftonline.com/${PERSONAL_TID}/v2.0`,
      `https://sts.windows.net/${TID}/`,
      'https://evil.example',
      `https://login.microsoftonline.com/${TID}/v2.0/`,
    ]) {
      await expect(verify(make(), { iss }), iss).rejects.toMatchObject({
        details: { reason: 'issuer' },
      })
    }
  })

  it('rejects a tid that is not a GUID', async () => {
    await expect(
      verify(make(), { tid: 'common', iss: 'https://login.microsoftonline.com/common/v2.0' }),
    ).rejects.toMatchObject({ details: { reason: 'issuer' } })
  })

  it('a single-tenant app accepts only its own tenant', async () => {
    const single = make({ tenant: TID })
    await expect(verify(single, {})).resolves.toBeDefined()
    await expect(
      verify(single, {
        tid: PERSONAL_TID,
        iss: `https://login.microsoftonline.com/${PERSONAL_TID}/v2.0`,
      }),
    ).rejects.toMatchObject({ details: { reason: 'issuer' } })
  })
})

describe('microsoft: refresh and revoke', () => {
  const provider = make()

  it('rotates the refresh token on every use and needs the scope in the request', async () => {
    expect(provider.refresh).toMatchObject({ supported: true, rotation: 'always', sendScope: true })
    const seen: URLSearchParams[] = []
    const http = vi.fn(async (_url: unknown, init?: RequestInit) => {
      seen.push(new URLSearchParams(init!.body as URLSearchParams))
      return new Response(
        JSON.stringify({
          access_token: 'at',
          token_type: 'Bearer',
          refresh_token: 'rt-2',
          expires_in: 3599,
          scope: 'User.Read openid',
        }),
      )
    })
    const tokens = await refreshAccessToken({
      provider,
      refreshToken: 'rt-1',
      scopes: ['User.Read', 'openid'],
      http: http as never,
    })
    expect(seen[0]!.get('scope')).toBe('User.Read openid offline_access')
    expect(seen[0]!.get('refresh_token')).toBe('rt-1')
    expect(tokens).toMatchObject({ refreshToken: 'rt-2', scopes: ['User.Read', 'openid'] })
  })

  it('has no revocation endpoint', () => {
    expect(provider.revoke).toBeUndefined()
  })
})

describe('microsoft: review fixes', () => {
  it('asks for offline_access on refresh even when the token response did not list it, and does not store it as granted', async () => {
    const seen: URLSearchParams[] = []
    const http = (async (_url: unknown, init?: RequestInit) => {
      seen.push(new URLSearchParams(init!.body as URLSearchParams))
      return new Response(
        JSON.stringify({ access_token: 'at', token_type: 'Bearer', refresh_token: 'rt-2' }),
      )
    }) as never
    const tokens = await refreshAccessToken({
      provider: make(),
      refreshToken: 'rt-1',
      scopes: ['User.Read', 'openid'],
      http,
    })
    expect(seen[0]!.get('scope')!.split(' ').sort()).toEqual([
      'User.Read',
      'offline_access',
      'openid',
    ])
    expect(tokens.scopes).toEqual(['User.Read', 'openid'])
  })

  it('treats a refresh that needs interaction or fresh consent as a lost connection', async () => {
    for (const error of ['interaction_required', 'consent_required']) {
      const http = (async () =>
        new Response(JSON.stringify({ error, suberror: 'basic_action' }), { status: 400 })) as never
      const failure = await refreshAccessToken({
        provider: make(),
        refreshToken: 'x',
        scopes: [],
        http,
      }).catch((e: unknown) => e)
      expect((failure as { code: string }).code, error).toBe('NEEDS_REAUTH')
    }
  })

  async function issuerOk(tenant: string, tid: string) {
    const idp = await makeIdp()
    const token = await idp.sign({
      ...claims(),
      aud: 'client-1',
      tid,
      iss: `https://login.microsoftonline.com/${tid}/v2.0`,
    })
    return verifyIdToken({ ...idp.input(token), provider: make({ tenant }) }).then(
      () => true,
      () => false,
    )
  }

  it('consumers accepts only the personal-account tenant, organizations never does', async () => {
    expect(await issuerOk('consumers', PERSONAL_TID)).toBe(true)
    expect(await issuerOk('consumers', TID)).toBe(false)
    expect(await issuerOk('organizations', TID)).toBe(true)
    expect(await issuerOk('organizations', PERSONAL_TID)).toBe(false)
    expect(await issuerOk('common', PERSONAL_TID)).toBe(true)
  })

  it('a tenant id given in upper case still pins the tenant', async () => {
    expect(await issuerOk(TID.toUpperCase(), TID)).toBe(true)
    expect(await issuerOk(TID.toUpperCase(), PERSONAL_TID)).toBe(false)
  })
})

describe('microsoft: granted scopes', () => {
  it('stores Graph scopes under the names asked for, whatever the resource prefix or case Entra reports', async () => {
    const http = (async () =>
      new Response(
        JSON.stringify({
          access_token: 'at',
          token_type: 'Bearer',
          refresh_token: 'rt-2',
          scope:
            'openid profile email https://graph.microsoft.com/Calendars.Read https://graph.microsoft.com/mail.read https://other.example/X.Read',
        }),
      )) as never
    const tokens = await refreshAccessToken({
      provider: make(),
      refreshToken: 'rt-1',
      scopes: ['openid', 'profile', 'email', 'Calendars.Read', 'Mail.Read'],
      http,
    })
    expect(tokens.scopes).toEqual([
      'openid',
      'profile',
      'email',
      'Calendars.Read',
      'Mail.Read',
      'https://other.example/X.Read',
    ])
  })
})
