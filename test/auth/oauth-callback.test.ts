import { describe, expect, it, vi } from 'vitest'
import type { AuthHooks } from '../../src/auth/types'
import { AuthError } from '../../src/core/errors'
import { makeProvider } from '../oauth/fixtures'
import { GOOD_PASSWORD, setupOAuth } from './oauth-helpers'

const ADA = { sub: 'g-1', email: 'ada@example.com', name: 'Ada' }
const creds = { email: 'ada@example.com', password: GOOD_PASSWORD }

const errorCodeOf = (response: Response) => {
  const location = new URL(response.headers.get('location')!)
  expect(location.origin + location.pathname).toBe('http://localhost:8080/auth-error')
  return location.searchParams.get('code')
}

describe('GET /oauth/:provider/callback: signing in', () => {
  it('creates a user and a login-identity account, signs them in, and redirects', async () => {
    const t = await setupOAuth()
    const r = await t.signIn(ADA)
    expect(r.status).toBe(302)
    expect(r.response.headers.get('location')).toBe('http://localhost:8080/')
    expect(r.sessionCookie).toMatch(/^jba_session=[A-Za-z0-9_-]{43}$/)

    const user = (await t.storage.users.byEmail('ada@example.com'))!
    expect(user).toMatchObject({ name: 'Ada', passwordHash: null, twoFactorEnabled: false })
    expect(user.emailVerifiedAt).not.toBeNull()
    const [account] = await t.storage.accounts.listByUser(user.id)
    expect(account).toMatchObject({
      provider: 'mock',
      providerAccountId: 'g-1',
      isLoginIdentity: true,
      emailTrusted: true,
      status: 'active',
      label: 'ada@example.com',
      scopes: ['openid', 'email', 'profile'],
    })
    expect(account!.expiresAt).toEqual(new Date(t.clock.now().getTime() + 3600 * 1000))

    const me = await t.call('GET', '/session', { cookie: r.sessionCookie! })
    expect(me.json.user.email).toBe('ada@example.com')
    expect(me.json.session.amr).toEqual(['oauth:mock'])
  })

  it('clears the flow cookie and returns to the saved returnTo', async () => {
    const t = await setupOAuth()
    const r = await t.signIn(ADA, '?returnTo=%2Fdashboard%2F7')
    expect(r.response.headers.get('location')).toBe('http://localhost:8080/dashboard/7')
    expect(r.response.headers.getSetCookie().find((c) => c.startsWith('jba_flow='))).toMatch(
      /Max-Age=0/,
    )
  })

  it('stores tokens only encrypted, bound to their row and column (S7, S8)', async () => {
    const t = await setupOAuth()
    await t.signIn(ADA)
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    const [account] = await t.storage.accounts.listByUser(user.id)
    const dump = JSON.stringify(account)
    expect(dump).not.toMatch(/mock-at-|mock-rt-/)
    expect(account!.refreshTokenEnc).not.toBeNull()

    const sealer = (await import('../../src/vault/seal')).createSealer(t.options.vault)
    const open = (
      column: string,
      rowId = account!.id,
      ciphertext = column === 'access' ? account!.accessTokenEnc : account!.refreshTokenEnc!,
    ) => sealer.open({ rowId, column, ciphertext, keyVersion: account!.encKeyVersion })
    expect(await open('access')).toMatch(/^mock-at-/)
    expect(await open('refresh')).toMatch(/^mock-rt-/)
    await expect(open('refresh', account!.id, account!.accessTokenEnc)).rejects.toBeInstanceOf(
      AuthError,
    ) // swapped columns
    await expect(open('access', 'another-row-id')).rejects.toBeInstanceOf(AuthError) // copied to another row
  })

  it('signs a returning user in without creating anything, keeping the fresh tokens of that sign-in', async () => {
    const t = await setupOAuth()
    await t.signIn(ADA)
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    const [before] = await t.storage.accounts.listByUser(user.id)
    const again = await t.signIn(ADA)
    expect(again.sessionCookie).toBeDefined()
    const after = await t.storage.accounts.listByUser(user.id)
    expect(after).toHaveLength(1)
    expect(after[0]).toMatchObject({ id: before!.id, scopes: before!.scopes, status: 'active' })
    expect(after[0]!.accessTokenEnc).not.toEqual(before!.accessTokenEnc)
    expect(await t.storage.sessions.listByUser(user.id)).toHaveLength(2)
  })

  it('a sign-in repairs a lost connection, but never narrows a working one', async () => {
    const t = await setupOAuth()
    await t.signIn(ADA)
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    const [first] = await t.storage.accounts.listByUser(user.id)
    // A link added a widget's scope that a sign-in does not ask for again.
    const wider = await t.storage.accounts.update(first!.id, {
      scopes: [...first!.scopes, 'extra'],
    })
    await t.signIn(ADA)
    expect(await t.storage.accounts.byId(first!.id)).toEqual(wider)

    await t.storage.accounts.update(first!.id, { status: 'needs_reauth' })
    await t.signIn(ADA)
    const repaired = (await t.storage.accounts.byId(first!.id))!
    expect(repaired).toMatchObject({ status: 'active', scopes: ['openid', 'email', 'profile'] })
    expect(repaired.accessTokenEnc).not.toEqual(wider.accessTokenEnc)
  })

  it('refuses a data-only account as a way to sign in', async () => {
    const t = await setupOAuth()
    await t.signIn(ADA)
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    const [account] = await t.storage.accounts.listByUser(user.id)
    await t.storage.accounts.update(account!.id, { isLoginIdentity: false })
    const r = await t.signIn(ADA)
    expect(errorCodeOf(r.response)).toBe('ACCOUNT_NOT_LOGIN_IDENTITY')
    expect(r.sessionCookie).toBeUndefined()
  })

  it('replaces a session the browser already holds (no fixation)', async () => {
    const t = await setupOAuth()
    const user = await t.signUpVerified('grace@example.com')
    const { response } = await t.call('POST', '/sign-in/email', {
      body: { email: 'grace@example.com', password: GOOD_PASSWORD },
    })
    const held = t.cookieOf(response)
    const r = await t.signIn(ADA, '', held)
    expect(r.sessionCookie).toBeDefined()
    expect((await t.call('GET', '/session', { cookie: held })).json).toBeNull()
    expect(await t.storage.sessions.listByUser(user.id)).toEqual([])
  })

  it('never lets two simultaneous callbacks for one state both succeed', async () => {
    const t = await setupOAuth()
    const started = await t.start()
    const a = t.mock.authorize(started.location!, ADA)
    const results = await Promise.all([
      t.callback({ code: a.code, state: a.state, iss: a.iss }, started.flowCookie, '198.51.100.1'),
      t.callback({ code: a.code, state: a.state, iss: a.iss }, started.flowCookie, '198.51.100.2'),
    ])
    const succeeded = results.filter(
      (r) => r.response.headers.get('location') === 'http://localhost:8080/',
    )
    expect(succeeded).toHaveLength(1)
    expect(await t.storage.users.byEmail('ada@example.com')).not.toBeNull()
  })
})

describe('callback: two sign-ins for one person at once', () => {
  it('creates one user and signs both browsers in', async () => {
    const t = await setupOAuth()
    // Make both requests look the account up before either has created it.
    const lookup = t.storage.accounts.byProvider.bind(t.storage.accounts)
    let arrived = 0
    let release!: () => void
    const bothArrived = new Promise<void>((resolve) => (release = resolve))
    t.storage.accounts.byProvider = async (provider, accountId) => {
      const found = await lookup(provider, accountId)
      if (arrived < 2) {
        arrived++
        if (arrived === 2) release()
        await bothArrived
      }
      return found
    }
    const [a, b] = await Promise.all([t.signIn(ADA), t.signIn(ADA)])
    expect(a.sessionCookie).toBeDefined()
    expect(b.sessionCookie).toBeDefined()
    const user = (await t.storage.users.byEmail('ada@example.com'))!
    expect(await t.storage.accounts.listByUser(user.id)).toHaveLength(1)
  })
})

describe('callback: the state and the browser (S2, S3)', () => {
  it('rejects an unknown state', async () => {
    const t = await setupOAuth()
    const started = await t.start()
    const r = await t.callback({ code: 'x', state: 'a'.repeat(43) }, started.flowCookie)
    expect(errorCodeOf(r.response)).toBe('OAUTH_STATE_INVALID')
  })

  it('rejects a reused state', async () => {
    const t = await setupOAuth()
    const first = await t.signIn(ADA)
    const replay = await t.callback(
      { code: first.authorized.code, state: first.authorized.state, iss: first.authorized.iss },
      first.started.flowCookie,
    )
    expect(errorCodeOf(replay.response)).toBe('OAUTH_STATE_INVALID')
  })

  it('rejects an expired state', async () => {
    const t = await setupOAuth()
    const started = await t.start()
    const a = t.mock.authorize(started.location!, ADA)
    t.clock.advance(11 * 60 * 1000)
    const r = await t.callback({ code: a.code, state: a.state, iss: a.iss }, started.flowCookie)
    expect(errorCodeOf(r.response)).toBe('OAUTH_STATE_INVALID')
  })

  it("rejects a callback from another browser: no flow cookie, or somebody else's (login CSRF)", async () => {
    const t = await setupOAuth()
    const attacker = await t.start()
    const a = t.mock.authorize(attacker.location!, ADA)
    const victimStart = await t.start()
    // the attacker's callback URL is delivered to the victim's browser
    const withVictimCookie = await t.callback(
      { code: a.code, state: a.state, iss: a.iss },
      victimStart.flowCookie,
    )
    expect(errorCodeOf(withVictimCookie.response)).toBe('OAUTH_STATE_INVALID')
    expect(await t.storage.users.byEmail('ada@example.com')).toBeNull()

    const attacker2 = await t.start()
    const b = t.mock.authorize(attacker2.location!, ADA)
    const noCookie = await t.callback({ code: b.code, state: b.state, iss: b.iss })
    expect(errorCodeOf(noCookie.response)).toBe('OAUTH_STATE_INVALID')
    expect(await t.storage.users.byEmail('ada@example.com')).toBeNull()
  })

  it('rejects a state that belongs to another provider, and spends it', async () => {
    const t = await setupOAuth({}, {}, [makeProvider({ id: 'other' })])
    const started = await t.start()
    const state = started.location!.searchParams.get('state')!
    const r = await t.call('GET', `/oauth/other/callback?code=x&state=${state}`, {
      cookie: started.flowCookie!,
    })
    expect(errorCodeOf(r.response)).toBe('OAUTH_STATE_INVALID')
    expect(await t.kv.get(`flow:${state}`)).toBeNull()
  })
})

describe('callback: what the provider says', () => {
  it('turns a provider error into an error redirect carrying only a code', async () => {
    const t = await setupOAuth()
    const started = await t.start()
    const r = await t.callback(
      {
        error: 'access_denied',
        error_description: 'user said no with secret detail',
        state: started.location!.searchParams.get('state')!,
      },
      started.flowCookie,
    )
    expect(errorCodeOf(r.response)).toBe('OAUTH_PROVIDER_ERROR')
    expect(r.response.headers.get('location')).not.toContain('secret')
    expect(t.logs).toContainEqual({
      level: 'warn',
      event: 'oauth.provider_refused',
      fields: { provider: 'mock', providerError: 'access_denied' },
    })
  })

  it('checks the iss parameter (S5)', async () => {
    const t = await setupOAuth({ issParameterRequired: true })
    const run = async (
      mutate: (params: {
        code: string
        state: string
        iss?: string
      }) => Record<string, string | undefined>,
    ) => {
      const started = await t.start()
      const a = t.mock.authorize(started.location!, {
        ...ADA,
        sub: `u-${Math.random()}`,
        email: `${Math.random().toString(36).slice(2)}@example.com`,
      })
      return errorCodeOf((await t.callback(mutate(a), started.flowCookie)).response)
    }
    expect(await run((a) => ({ ...a, iss: 'https://evil.test' }))).toBe('OAUTH_ISS_MISMATCH')
    expect(await run((a) => ({ code: a.code, state: a.state }))).toBe('OAUTH_ISS_MISMATCH') // required and missing
  })

  it('accepts a missing iss when the provider does not require it', async () => {
    const t = await setupOAuth()
    const started = await t.start()
    const a = t.mock.authorize(started.location!, ADA)
    const r = await t.callback({ code: a.code, state: a.state }, started.flowCookie)
    expect(r.response.headers.get('location')).toBe('http://localhost:8080/')
  })

  it('rejects a callback without a code', async () => {
    const t = await setupOAuth()
    const started = await t.start()
    const r = await t.callback(
      { state: started.location!.searchParams.get('state')! },
      started.flowCookie,
    )
    expect(errorCodeOf(r.response)).toBe('OAUTH_PROVIDER_ERROR')
  })

  it.each([
    'wrongNonce',
    'expired',
    'algNone',
    'wrongIssuer',
    'wrongAudience',
    'badSignature',
  ] as const)('rejects an id_token with the fault %s and creates nothing (S4)', async (fault) => {
    const t = await setupOAuth()
    t.mock.knobs.idTokenFault = fault
    const r = await t.signIn(ADA)
    expect(errorCodeOf(r.response)).toBe('ID_TOKEN_INVALID')
    expect(await t.storage.users.byEmail('ada@example.com')).toBeNull()
    expect(r.sessionCookie).toBeUndefined()
  })

  it('reports a failing token endpoint and a provider outage as errors, creating nothing', async () => {
    const t = await setupOAuth()
    t.mock.failNextTokenWith('invalid_grant')
    expect(errorCodeOf((await t.signIn(ADA)).response)).toBe('OAUTH_PROVIDER_ERROR')
    t.mock.failNextTokenWith(503)
    expect(errorCodeOf((await t.signIn(ADA)).response)).toBe('PROVIDER_UNAVAILABLE')
    expect(await t.storage.users.byEmail('ada@example.com')).toBeNull()
  })

  it('limits callbacks per client address', async () => {
    const t = await setupOAuth()
    for (let i = 0; i < 30; i++) await t.callback({ code: 'x', state: 'a'.repeat(43) })
    const r = await t.callback({ code: 'x', state: 'a'.repeat(43) })
    expect(errorCodeOf(r.response)).toBe('RATE_LIMITED')
  })
})

describe('callback: new users and their email', () => {
  it('creates a user with an unverified email when the provider does not vouch for it (S29)', async () => {
    const t = await setupOAuth()
    await t.signIn({ sub: 's-1', email: 'spot@example.com', emailVerified: false })
    expect((await t.storage.users.byEmail('spot@example.com'))!.emailVerifiedAt).toBeNull()
  })

  it('needs an email address: a provider that gives none cannot create a user', async () => {
    const t = await setupOAuth({ kind: 'userinfo' })
    const r = await t.signIn({ sub: 'gh-1', name: 'No Email' })
    expect(errorCodeOf(r.response)).toBe('OAUTH_PROVIDER_ERROR')
    expect(r.sessionCookie).toBeUndefined()
  })

  it('works with providers whose identity comes from a userinfo endpoint', async () => {
    const t = await setupOAuth({ kind: 'userinfo' })
    const r = await t.signIn({ sub: 'gh-9', email: 'octo@example.com', name: 'Octo' })
    expect(r.sessionCookie).toBeDefined()
    expect((await t.storage.users.byEmail('octo@example.com'))!.name).toBe('Octo')
  })

  it('strips control characters from provider-supplied text instead of failing at the database', async () => {
    const t = await setupOAuth()
    const r = await t.signIn({
      sub: 'g-2',
      email: 'nul@example.com',
      name: 'Ada\u0000 Lovelace\u0007',
    })
    expect(r.sessionCookie).toBeDefined()
    expect((await t.storage.users.byEmail('nul@example.com'))!.name).toBe('Ada Lovelace')
  })
})

describe('callback: hooks', () => {
  it('runs user.created, account.linked and session.created, without tokens, and survives failing hooks', async () => {
    const seen: Array<[string, unknown]> = []
    const t = await setupOAuth(
      {},
      {
        hooks: {
          'user.created': (e) => void seen.push(['user.created', e]),
          'account.linked': (e) => {
            seen.push(['account.linked', e])
            throw new Error('boom')
          },
          'session.created': (e) => void seen.push(['session.created', e]),
        },
      },
    )
    const r = await t.signIn(ADA)
    expect(r.sessionCookie).toBeDefined()
    expect(seen.map(([name]) => name)).toEqual([
      'user.created',
      'account.linked',
      'session.created',
    ])
    expect(JSON.stringify(seen)).not.toMatch(/mock-at-|mock-rt-|Enc|passwordHash/)
    expect(seen[2]![1]).toMatchObject({ method: 'oauth' })
    expect(seen[1]![1]).toMatchObject({
      intent: 'login',
      account: { provider: 'mock', isLoginIdentity: true },
    })
  })

  it('lets authorize.signIn veto a sign-in before anything is created', async () => {
    const check = vi.fn((_event: Parameters<NonNullable<AuthHooks['authorize.signIn']>>[0]) => {
      throw new Error('invite only')
    })
    const t = await setupOAuth({}, { hooks: { 'authorize.signIn': check } })
    const r = await t.signIn(ADA)
    expect(errorCodeOf(r.response)).toBe('SIGN_IN_REFUSED')
    expect(check).toHaveBeenCalledWith(
      expect.objectContaining({
        provider: 'mock',
        intent: 'login',
        identity: expect.objectContaining({ email: 'ada@example.com' }),
      }),
    )
    expect(check.mock.calls[0]![0].identity).not.toHaveProperty('profile')
    expect(await t.storage.users.byEmail('ada@example.com')).toBeNull()
    expect(r.response.headers.get('location')).not.toContain('invite')
  })

  it('passes an AuthError thrown by the veto through unchanged', async () => {
    const t = await setupOAuth(
      {},
      {
        hooks: {
          'authorize.signIn': () => {
            throw new AuthError('EMAIL_NOT_VERIFIED')
          },
        },
      },
    )
    expect(errorCodeOf((await t.signIn(ADA)).response)).toBe('EMAIL_NOT_VERIFIED')
  })
})

describe('callback: secrets stay out of the logs (S10)', () => {
  it('a whole sign-in, and a failed one, log no token, code, state, verifier or cookie', async () => {
    const t = await setupOAuth()
    const ok = await t.signIn(ADA)
    t.mock.knobs.idTokenFault = 'wrongNonce'
    const bad = await t.signIn({ ...ADA, sub: 'g-2', email: 'x@example.com' })
    const logged = JSON.stringify(t.logs)
    for (const secret of [
      ok.authorized.code,
      ok.authorized.state,
      bad.authorized.code,
      bad.authorized.state,
      'mock-at-',
      'mock-rt-',
      ok.sessionCookie!.split('=')[1]!,
    ]) {
      expect(logged).not.toContain(secret)
    }
  })
})

describe('the flow cookie with several flows under way', () => {
  const flowCookieOf = (response: Response) =>
    response.headers
      .getSetCookie()
      .find((c) => c.startsWith('jba_flow='))
      ?.split(';')[0]

  it('two tabs: each start adds to the cookie, and each callback succeeds', async () => {
    const t = await setupOAuth()
    const first = await t.start()
    const second = await t.start('', first.flowCookie)
    expect(second.flowCookie).toMatch(/^jba_flow=[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$/)

    // The first tab finishes: it signs in, and the cookie keeps only the second tab's flow.
    const a = t.mock.authorize(first.location!, ADA)
    const done = await t.callback({ code: a.code, state: a.state, iss: a.iss }, second.flowCookie)
    expect(done.response.headers.get('location')).toBe('http://localhost:8080/')
    const left = flowCookieOf(done.response)!
    expect(left).toMatch(/^jba_flow=[A-Za-z0-9_-]{43}$/)
    expect(second.flowCookie).toContain(left.split('=')[1]!)

    // The second tab finishes with what is left; the cookie is then cleared.
    const b = t.mock.authorize(second.location!, ADA)
    const doneToo = await t.callback({ code: b.code, state: b.state, iss: b.iss }, left)
    expect(doneToo.response.headers.get('location')).toBe('http://localhost:8080/')
    expect(flowCookieOf(doneToo.response)).toBe('jba_flow=')
  })

  it('another site sending the browser to start does not break a flow in progress', async () => {
    const t = await setupOAuth()
    const mine = await t.start()
    // A forced start adds a flow beside ours instead of replacing it.
    let cookie = mine.flowCookie!
    const forced = await t.start('', cookie)
    cookie = forced.flowCookie!
    expect(cookie.split('=')[1]!.split('.')).toHaveLength(2)
    const a = t.mock.authorize(mine.location!, ADA)
    const done = await t.callback({ code: a.code, state: a.state, iss: a.iss }, cookie)
    expect(done.response.headers.get('location')).toBe('http://localhost:8080/')
  })

  it('keeps at most three flows: the oldest is dropped', async () => {
    const t = await setupOAuth()
    const oldest = await t.start()
    let cookie = oldest.flowCookie!
    for (let i = 0; i < 3; i++) cookie = (await t.start('', cookie)).flowCookie!
    expect(cookie.split('=')[1]!.split('.')).toHaveLength(3)
    const a = t.mock.authorize(oldest.location!, ADA)
    const r = await t.callback({ code: a.code, state: a.state, iss: a.iss }, cookie)
    expect(errorCodeOf(r.response)).toBe('OAUTH_STATE_INVALID')
  })

  it('a callback with an unknown state leaves the cookie alone', async () => {
    const t = await setupOAuth()
    const started = await t.start()
    const r = await t.callback({ code: 'x', state: 'A'.repeat(43) }, started.flowCookie)
    expect(errorCodeOf(r.response)).toBe('OAUTH_STATE_INVALID')
    expect(flowCookieOf(r.response)).toBeUndefined()
    const a = t.mock.authorize(started.location!, ADA)
    const done = await t.callback({ code: a.code, state: a.state, iss: a.iss }, started.flowCookie)
    expect(done.response.headers.get('location')).toBe('http://localhost:8080/')
  })
})
