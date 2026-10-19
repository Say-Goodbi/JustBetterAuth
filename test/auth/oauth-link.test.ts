import { describe, expect, it } from 'vitest'
import { createSealer } from '../../src/vault/seal'
import { GOOD_PASSWORD, setupOAuth } from './oauth-helpers'

const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }
const errorCodeOf = (response: Response) =>
  new URL(response.headers.get('location')!).searchParams.get('code')

async function signedInUser(t: Awaited<ReturnType<typeof setupOAuth>>, email = 'ada@example.com') {
  const user = await t.signUpVerified(email)
  const { response } = await t.call('POST', '/sign-in/email', {
    body: { email, password: GOOD_PASSWORD },
    ip: `198.51.100.${email.length}`,
  })
  return { user, cookie: t.cookieOf(response) }
}

/** The link dance: start with the session, the provider authorizes, callback with session and flow cookies. */
async function link(
  t: Awaited<ReturnType<typeof setupOAuth>>,
  cookie: string,
  sub: string,
  query = '',
) {
  const started = await t.start(`?intent=link${query}`, cookie)
  const a = t.mock.authorize(started.location!, {
    sub,
    email: `${sub}@provider.example`,
    name: sub,
  })
  const result = await t.callback(
    { code: a.code, state: a.state, iss: a.iss },
    `${started.flowCookie}; ${cookie}`,
  )
  return { started, ...result, sessionCookie: t.cookieNamed(result.response, 'jba_session') }
}

describe('linking an account (intent=link)', () => {
  it('adds a data account to the signed-in user, who stays signed in on a new token', async () => {
    const t = await setupOAuth()
    const { user, cookie } = await signedInUser(t)
    const r = await link(t, cookie, 'g-1', '&returnTo=%2Faccount')
    expect(r.response.headers.get('location')).toBe('http://localhost:8080/account')

    const [account] = await t.storage.accounts.listByUser(user.id)
    expect(account).toMatchObject({
      provider: 'mock',
      providerAccountId: 'g-1',
      isLoginIdentity: false,
      status: 'active',
      label: 'g-1@provider.example',
    })
    expect(account!.refreshTokenEnc).not.toBeNull()

    expect(r.sessionCookie).toBeDefined()
    expect(r.sessionCookie).not.toBe(cookie)
    expect((await t.call('GET', '/session', { cookie })).json).toBeNull()
    expect((await t.call('GET', '/session', { cookie: r.sessionCookie! })).json.user.id).toBe(
      user.id,
    )
  })

  it('keeps the new session as old as the sign-in (linking is not a fresh login)', async () => {
    const t = await setupOAuth()
    const { user, cookie } = await signedInUser(t)
    const [before] = await t.storage.sessions.listByUser(user.id)
    t.clock.advance(5 * 60 * 1000)
    await link(t, cookie, 'g-1')
    const [after] = await t.storage.sessions.listByUser(user.id)
    expect(after!.createdAt).toEqual(before!.createdAt)
    expect(after!.absoluteExpiresAt).toEqual(before!.absoluteExpiresAt)
  })

  it('links several accounts of one provider, none of them a sign-in account', async () => {
    const t = await setupOAuth()
    const { user, cookie } = await signedInUser(t)
    const first = await link(t, cookie, 'g-1', '&selectAccount=true')
    const second = await link(t, first.sessionCookie!, 'g-2')
    const accounts = await t.storage.accounts.listByUser(user.id)
    expect(accounts.map((a) => a.providerAccountId).sort()).toEqual(['g-1', 'g-2'])
    expect(accounts.every((a) => !a.isLoginIdentity)).toBe(true)
    expect(second.sessionCookie).toBeDefined()
  })

  it('linking an account again replaces its tokens and scopes, clears needs_reauth, and keeps its label and role', async () => {
    const t = await setupOAuth()
    const { user, cookie } = await signedInUser(t)
    const first = await link(t, cookie, 'g-1')
    const [before] = await t.storage.accounts.listByUser(user.id)
    await t.storage.accounts.update(before!.id, {
      status: 'needs_reauth',
      label: 'My work Google',
      scopes: ['openid'],
    })

    await link(t, first.sessionCookie!, 'g-1', '&scopes=extra.read')
    const accounts = await t.storage.accounts.listByUser(user.id)
    expect(accounts).toHaveLength(1)
    expect(accounts[0]).toMatchObject({
      id: before!.id,
      status: 'active',
      label: 'My work Google',
      isLoginIdentity: false,
    })
    expect(accounts[0]!.scopes).toEqual(['openid', 'email', 'profile', 'extra.read'])
    expect(accounts[0]!.accessTokenEnc).not.toEqual(before!.accessTokenEnc)
    const sealer = createSealer(t.options.vault)
    const token = await sealer.open({
      rowId: before!.id,
      column: 'access',
      ciphertext: accounts[0]!.accessTokenEnc,
      keyVersion: accounts[0]!.encKeyVersion,
    })
    expect(token).toMatch(/^mock-at-/)
  })

  it('refuses an account that belongs to another user, changing nothing (S19)', async () => {
    const t = await setupOAuth()
    const ada = await signedInUser(t)
    const grace = await signedInUser(t, 'grace@example.com')
    await link(t, grace.cookie, 'g-1')
    const [theirs] = await t.storage.accounts.listByUser(grace.user.id)

    const r = await link(t, ada.cookie, 'g-1')
    expect(errorCodeOf(r.response)).toBe('ACCOUNT_OWNED_BY_OTHER_USER')
    expect(r.sessionCookie).toBeUndefined()
    expect(await t.storage.accounts.listByUser(ada.user.id)).toEqual([])
    expect((await t.storage.accounts.byId(theirs!.id))!.userId).toBe(grace.user.id)
    expect((await t.call('GET', '/session', { cookie: ada.cookie })).json).not.toBeNull() // session untouched
  })

  it('needs the same signed-in user at the callback: no session, or somebody else', async () => {
    const t = await setupOAuth()
    const ada = await signedInUser(t)
    const grace = await signedInUser(t, 'grace@example.com')

    const started = await t.start('?intent=link', ada.cookie)
    const a = t.mock.authorize(started.location!, { sub: 'g-1', email: 'g@provider.example' })
    const noSession = await t.callback(
      { code: a.code, state: a.state, iss: a.iss },
      started.flowCookie,
    )
    expect(errorCodeOf(noSession.response)).toBe('UNAUTHENTICATED')

    const started2 = await t.start('?intent=link', ada.cookie)
    const b = t.mock.authorize(started2.location!, { sub: 'g-2', email: 'g2@provider.example' })
    const otherUser = await t.callback(
      { code: b.code, state: b.state, iss: b.iss },
      `${started2.flowCookie}; ${grace.cookie}`,
    )
    expect(errorCodeOf(otherUser.response)).toBe('OAUTH_STATE_INVALID')
    expect(await t.storage.accounts.listByUser(ada.user.id)).toEqual([])
    expect(await t.storage.accounts.listByUser(grace.user.id)).toEqual([])
  })

  it('needs no recent sign-in: an old session links a data account, which cannot sign in', async () => {
    const t = await setupOAuth()
    const { user, cookie } = await signedInUser(t)
    t.clock.advance(60 * 60 * 1000) // an hour after signing in
    const started = await t.start('?intent=link', cookie)
    const a = t.mock.authorize(started.location!, { sub: 'g-1', email: 'g@provider.example' })
    const r = await t.callback(
      { code: a.code, state: a.state, iss: a.iss },
      `${started.flowCookie}; ${cookie}`,
    )
    expect(r.status).toBe(302)
    const [linked] = await t.storage.accounts.listByUser(user.id)
    expect(linked).toMatchObject({ providerAccountId: 'g-1', isLoginIdentity: false })
    // Making it a way to sign in still needs a recent sign-in.
    const patched = await t.call('PATCH', `/accounts/${linked!.id}`, {
      cookie: t.cookieOf(r.response) ?? cookie,
      body: { isLoginIdentity: true },
    })
    expect(patched.json.error.code).toBe('REAUTH_REQUIRED')
  })

  it('runs account.linked with intent link and the veto with intent link, and no session.created', async () => {
    const events: string[] = []
    const t = await setupOAuth(
      {},
      {
        hooks: {
          'account.linked': (e) =>
            void events.push(`linked:${e.intent}:${e.account.isLoginIdentity}`),
          'authorize.signIn': (e) => void events.push(`veto:${e.intent}`),
          'session.created': () => void events.push('session.created'),
        },
      },
    )
    const { cookie } = await signedInUser(t)
    events.length = 0
    await link(t, cookie, 'g-1')
    expect(events).toEqual(['veto:link', 'linked:link:false'])
  })

  it('a veto stops a link before anything is stored', async () => {
    const t = await setupOAuth(
      {},
      {
        hooks: {
          'authorize.signIn': () => {
            throw new Error('no')
          },
        },
      },
    )
    const { user, cookie } = await signedInUser(t)
    const r = await link(t, cookie, 'g-1')
    expect(errorCodeOf(r.response)).toBe('SIGN_IN_REFUSED')
    expect(await t.storage.accounts.listByUser(user.id)).toEqual([])
  })
})
