import { describe, expect, it } from 'vitest'
import { buildAuthorizationUrl } from '../../src/oauth/authorize-url'
import { identityOf } from '../../src/oauth/provider'
import { google } from '../../src/providers'

const provider = google({
  clientId: 'cid',
  clientSecret: 'csecret',
  scopes: ['https://www.googleapis.com/auth/gmail.readonly'],
})
const flow = {
  redirectUri: 'http://localhost:8080/cb',
  state: 's',
  codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
  nonce: 'n',
  provider,
}

describe('google', () => {
  it('asks for openid email profile plus the configured scopes', () => {
    const url = buildAuthorizationUrl({
      ...flow,
      intent: 'login',
      selectAccount: false,
      offline: false,
    })
    expect(url.origin + url.pathname).toBe('https://accounts.google.com/o/oauth2/v2/auth')
    expect(url.searchParams.get('scope')).toBe(
      'openid email profile https://www.googleapis.com/auth/gmail.readonly',
    )
    expect(url.searchParams.has('prompt')).toBe(false)
    expect(url.searchParams.has('access_type')).toBe(false)
  })

  it('offline access asks for access_type=offline and consent; the account picker combines with it', () => {
    const offline = buildAuthorizationUrl({
      ...flow,
      intent: 'link',
      selectAccount: false,
      offline: true,
    })
    expect(offline.searchParams.get('access_type')).toBe('offline')
    expect(offline.searchParams.get('prompt')).toBe('consent')
    expect(offline.searchParams.get('include_granted_scopes')).toBe('true')
    const both = buildAuthorizationUrl({
      ...flow,
      intent: 'link',
      selectAccount: true,
      offline: true,
    })
    expect(both.searchParams.get('prompt')).toBe('select_account consent')
    const picker = buildAuthorizationUrl({
      ...flow,
      intent: 'login',
      selectAccount: true,
      offline: false,
      loginHint: 'ada@example.com',
    })
    expect(picker.searchParams.get('prompt')).toBe('select_account')
    expect(picker.searchParams.get('login_hint')).toBe('ada@example.com')
  })

  it('identifies by sub, never by email', () => {
    const identity = identityOf(provider, {
      sub: '1234',
      email: 'ada@example.com',
      email_verified: true,
      name: 'Ada',
      picture: 'https://img/a.png',
    })
    expect(identity).toEqual({
      accountId: '1234',
      email: 'ada@example.com',
      emailVerified: true,
      name: 'Ada',
      image: 'https://img/a.png',
      profile: { picture: 'https://img/a.png' },
    })
  })

  it('trusts the email only when email_verified is exactly true', () => {
    for (const [claims, trusted] of [
      [{ sub: '1', email: 'a@b.co', email_verified: true }, true],
      [{ sub: '1', email: 'a@b.co', email_verified: false }, false],
      [{ sub: '1', email: 'a@b.co', email_verified: 'true' }, false],
      [{ sub: '1', email: 'a@b.co' }, false],
      [{ sub: '1', email_verified: true }, false],
    ] as const) {
      expect(provider.emailTrust(claims), JSON.stringify(claims)).toBe(trusted)
    }
  })

  it('accepts both spellings of the Google issuer and nothing else', () => {
    const issuer = provider.identity.kind === 'oidc' ? provider.identity.issuer : undefined
    expect(typeof issuer).toBe('function')
    const check = issuer as (claims: Record<string, unknown>) => boolean
    expect(check({ iss: 'https://accounts.google.com' })).toBe(true)
    expect(check({ iss: 'accounts.google.com' })).toBe(true)
    expect(check({ iss: 'https://accounts.google.com.evil.example' })).toBe(false)
    expect(check({})).toBe(false)
  })

  it('reuses the refresh token on refresh (Google does not rotate it)', () => {
    expect(provider.refresh).toMatchObject({ supported: true, rotation: 'never', sendScope: false })
  })

  it('revokes through the revoke endpoint with the token in the body', () => {
    const request = provider.revoke!.buildRequest('tok-1', 'refresh', provider)
    expect(provider.revoke!.url).toBe('https://oauth2.googleapis.com/revoke')
    expect(String(request.body)).toBe('token=tok-1')
  })
})
