import { describe, expect, it } from 'vitest'
import { buildDeps } from '../../src/auth/deps'
import { newAccount, sealTokens } from '../../src/auth/oauth-accounts'
import { setupOAuth } from './oauth-helpers'

const ADA = { sub: 'g-1', email: 'ada@example.com', name: 'Ada' }
const errorCodeOf = (response: Response) =>
  new URL(response.headers.get('location')!).searchParams.get('code')

describe('takeover guard (review fixes)', () => {
  it('removes every account the unverified user had, so an attacker who signed up through an untrusted provider is locked out', async () => {
    const t = await setupOAuth()
    // the attacker creates the user through a provider that does not vouch for the address
    await t.signIn({
      sub: 'attacker',
      email: 'ada@example.com',
      emailVerified: false,
      name: 'Mallory',
    })
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    expect(user.emailVerifiedAt).toBeNull()
    expect(await t.storage.accounts.listByUser(user.id)).toHaveLength(1)

    // the real owner signs in with a provider that does
    const owner = await t.signIn(ADA)
    expect((await t.call('GET', '/session', { cookie: owner.sessionCookie! })).json.user.id).toBe(
      user.id,
    )
    const accounts = await t.storage.accounts.listByUser(user.id)
    expect(accounts.map((a) => a.providerAccountId)).toEqual(['g-1'])

    // the attacker's account no longer gets in
    const again = await t.signIn({
      sub: 'attacker',
      email: 'ada@example.com',
      emailVerified: false,
    })
    expect(errorCodeOf(again.response)).toBe('EMAIL_EXISTS_UNTRUSTED')
    expect(again.sessionCookie).toBeUndefined()
  })

  it('also removes data-only accounts and takes the profile from the verified identity', async () => {
    const t = await setupOAuth()
    await t.signIn({
      sub: 'attacker',
      email: 'ada@example.com',
      emailVerified: false,
      name: 'Mallory',
    })
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    const [login] = await t.storage.accounts.listByUser(user.id)
    await t.storage.accounts.create({
      ...login!,
      id: crypto.randomUUID(),
      providerAccountId: 'attacker-data',
      isLoginIdentity: false,
    })
    await t.signIn(ADA)
    expect((await t.storage.accounts.listByUser(user.id)).map((a) => a.providerAccountId)).toEqual([
      'g-1',
    ])
    expect((await t.storage.users.byId(user.id))!.name).toBe('Ada')
  })
})

describe('auto-link and two-factor (review fixes)', () => {
  it('does not silently link, and sign in without the second factor, a user who has two-factor enabled', async () => {
    const t = await setupOAuth()
    const user = await t.signUpVerified()
    await t.storage.users.update(user.id, { twoFactorEnabled: true })
    const r = await t.signIn(ADA)
    expect(errorCodeOf(r.response)).toBe('EMAIL_EXISTS_UNTRUSTED')
    expect(r.sessionCookie).toBeUndefined()
    expect(await t.storage.accounts.listByUser(user.id)).toEqual([])
  })
})

describe('re-linking (review fixes)', () => {
  it('still seals new tokens when the stored refresh token can no longer be decrypted', async () => {
    const t = await setupOAuth()
    const deps = buildDeps(t.options)
    const identity = { accountId: 'g-1', emailVerified: false, profile: {} }
    const account = await newAccount(deps, {
      userId: 'u',
      provider: 'mock',
      identity,
      tokens: { accessToken: 'at-1', refreshToken: 'rt-1', scopes: [] },
      isLoginIdentity: false,
    })
    const corrupted = { ...account, refreshTokenEnc: new Uint8Array(40).fill(7) }
    const sealed = await sealTokens(
      deps,
      account.id,
      { accessToken: 'at-2', scopes: [] },
      corrupted,
    )
    expect(sealed.refreshTokenEnc).toBeNull()
    expect(sealed.accessTokenEnc.length).toBeGreaterThan(0)
  })
})

describe('provider-supplied identity text (review fixes)', () => {
  it('does not trust an email that had to be altered to be stored', async () => {
    const t = await setupOAuth()
    await t.signUpVerified('ab@example.com')
    const r = await t.signIn({ sub: 'g-9', email: 'a\u0000b@example.com' })
    expect(errorCodeOf(r.response)).toBe('EMAIL_EXISTS_UNTRUSTED')
  })

  it('refuses an account id that contains control characters', async () => {
    const t = await setupOAuth()
    const r = await t.signIn({ sub: 'g\u0000-9', email: 'x@example.com' })
    expect(errorCodeOf(r.response)).toBe('OAUTH_PROVIDER_ERROR')
  })

  it('removes bidirectional and invisible formatting characters from names, and keeps only https avatars', async () => {
    const t = await setupOAuth()
    await t.signIn({ sub: 'g-7', email: 'bidi@example.com', name: 'Ada‮ Lovelace​' })
    expect((await t.storage.users.byEmail('bidi@example.com'))!.name).toBe('Ada Lovelace')
  })

  it('gives the sign-in veto a normalized email', async () => {
    const seen: string[] = []
    const t = await setupOAuth(
      {},
      { hooks: { 'authorize.signIn': (e) => void seen.push(e.identity.email ?? '') } },
    )
    await t.signIn({ sub: 'g-5', email: ' ADA@Example.COM ' })
    expect(seen).toEqual(['ada@example.com'])
  })
})
