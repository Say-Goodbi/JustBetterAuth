import { describe, expect, it, vi } from 'vitest'
import { buildAuthorizationUrl } from '../../src/oauth/authorize-url'
import { identityOf } from '../../src/oauth/provider'
import { github } from '../../src/providers'

const provider = github({ clientId: 'cid', clientSecret: 'csecret' })
const tokens = { accessToken: 'gho_token', scopes: ['read:user'] }
const user = {
  id: 583231,
  login: 'octocat',
  name: 'The Octocat',
  avatar_url: 'https://avatars/o.png',
}
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

const fetchWith = (routes: Record<string, Response>) =>
  vi.fn(
    async (url: string | URL | Request, _init?: RequestInit) =>
      routes[String(url)] ?? json({}, 404),
  )

async function load(routes: Record<string, Response>) {
  const http = fetchWith(routes)
  if (provider.identity.kind !== 'userinfo') throw new Error('userinfo expected')
  return { raw: await provider.identity.fetch(tokens, http as never), http }
}

describe('github', () => {
  it('asks for read:user and user:email, and never changes the security parameters', () => {
    const url = buildAuthorizationUrl({
      provider,
      redirectUri: 'http://localhost:8080/cb',
      state: 's',
      codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      intent: 'login',
      selectAccount: false,
      offline: false,
    })
    expect(url.searchParams.get('scope')).toBe('read:user user:email')
    expect(url.searchParams.get('code_challenge_method')).toBe('S256')
    expect(url.searchParams.has('nonce')).toBe(false)
  })

  it('asks for the account picker only when told to (linking another account)', () => {
    const url = (selectAccount: boolean) =>
      buildAuthorizationUrl({
        provider,
        redirectUri: 'http://localhost:8080/cb',
        state: 's',
        codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
        intent: 'link',
        selectAccount,
        offline: false,
      })
    expect(url(true).searchParams.get('prompt')).toBe('select_account')
    expect(url(false).searchParams.has('prompt')).toBe(false)
  })

  it('identifies by the numeric id and trusts only a primary, verified email', async () => {
    const { raw, http } = await load({
      'https://api.github.com/user': json(user),
      'https://api.github.com/user/emails': json([
        { email: 'other@example.com', primary: false, verified: true },
        { email: 'octo@example.com', primary: true, verified: true },
      ]),
    })
    expect(identityOf(provider, raw)).toEqual({
      accountId: '583231',
      email: 'octo@example.com',
      emailVerified: true,
      name: 'The Octocat',
      image: 'https://avatars/o.png',
      profile: { login: 'octocat', avatarUrl: 'https://avatars/o.png' },
    })
    const init = http.mock.calls[0]![1] as RequestInit
    expect((init.headers as Record<string, string>).authorization).toBe('Bearer gho_token')
  })

  it('does not trust a primary email that is unverified, or a verified one that is not primary', async () => {
    for (const emails of [
      [{ email: 'a@example.com', primary: true, verified: false }],
      [{ email: 'a@example.com', primary: false, verified: true }],
      [],
    ]) {
      const { raw } = await load({
        'https://api.github.com/user': json(user),
        'https://api.github.com/user/emails': json(emails),
      })
      const identity = identityOf(provider, raw)
      expect(identity.emailVerified).toBe(false)
      expect(identity.email).toBeUndefined()
    }
  })

  it('treats a missing user:email grant as "no email", not as a failure', async () => {
    const { raw } = await load({
      'https://api.github.com/user': json(user),
      'https://api.github.com/user/emails': json({ message: 'Not Found' }, 404),
    })
    expect(identityOf(provider, raw).emailVerified).toBe(false)
  })

  it('falls back to the login when the account has no display name', async () => {
    const { raw } = await load({
      'https://api.github.com/user': json({ ...user, name: null }),
      'https://api.github.com/user/emails': json([]),
    })
    expect(identityOf(provider, raw).name).toBe('octocat')
  })

  it('reports an invalid profile and an outage differently', async () => {
    await expect(
      load({ 'https://api.github.com/user': json({ message: 'Bad credentials' }, 401) }),
    ).rejects.toMatchObject({ code: 'OAUTH_PROVIDER_ERROR' })
    await expect(
      load({ 'https://api.github.com/user': json({ id: 'not-a-number', login: 'x' }) }),
    ).rejects.toMatchObject({ code: 'OAUTH_PROVIDER_ERROR' })
    await expect(load({ 'https://api.github.com/user': json({}, 502) })).rejects.toMatchObject({
      code: 'PROVIDER_UNAVAILABLE',
    })
    await expect(
      load({
        'https://api.github.com/user': json(user),
        'https://api.github.com/user/emails': json({}, 503),
      }),
    ).rejects.toMatchObject({ code: 'PROVIDER_UNAVAILABLE' })
  })

  it('refreshes (expiring tokens rotate at every refresh), since token expiry is a setting of the app at GitHub', () => {
    expect(provider.refresh).toMatchObject({ supported: true, rotation: 'always' })
  })

  it('revokes the grant with the app credentials and the token in the body', () => {
    const request = provider.revoke!.buildRequest('gho_token', 'access', provider)
    expect(provider.revoke).toMatchObject({
      method: 'DELETE',
      url: 'https://api.github.com/applications/cid/grant',
    })
    expect(request.method).toBe('DELETE')
    expect((request.headers as Record<string, string>).authorization).toBe(
      `Basic ${btoa('cid:csecret')}`,
    )
    expect(JSON.parse(String(request.body))).toEqual({ access_token: 'gho_token' })
  })
})
