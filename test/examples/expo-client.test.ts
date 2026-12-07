import { describe, expect, it } from 'vitest'
import {
  AuthClientError,
  createAuthClient,
} from '../../examples/expo-minimal/src/auth-client'
import { randomToken } from '../../src/crypto/random'
import { challengeFor } from '../../src/oauth/pkce'
import { GOOD_PASSWORD, ORIGIN } from '../auth/helpers'
import { setupOAuth } from '../auth/oauth-helpers'
import { codeFor, enableFor } from '../auth/two-factor-helpers'

/**
 * The mobile example's client, run against a real auth instance and the mock OAuth provider. The
 * device is played by fakes: a token store, a system browser that follows redirects with its own
 * cookie jar, and `fetch` that reaches the auth handler and one app route (`/api/repos`).
 */
const REDIRECT = 'jbaexample://auth'
type T = Awaited<ReturnType<typeof setupOAuth>>

function device(t: T, providerUser = { sub: 'gh-1', email: 'ada@example.com', name: 'Ada' }) {
  let stored: string | null = null
  const ip = { ip: '203.0.113.9' }

  // The app's own API: what a Nuxt route does with getUserSession and the vault.
  async function appRoute(request: Request): Promise<Response> {
    const session = await t.auth.api.getSession(request.headers)
    if (!session) return Response.json({ data: { code: 'UNAUTHENTICATED' } }, { status: 401 })
    try {
      const access = await t.auth.vault.getAccessToken({
        userId: session.user.id,
        provider: t.mock.provider.id,
      })
      return Response.json([`token:${access.token.slice(0, 4)}`])
    } catch (error) {
      const code = (error as { code?: string }).code ?? 'INTERNAL'
      return Response.json({ data: { code } }, { status: 404 })
    }
  }

  const fetchFake = (async (input: string | URL | Request, init?: RequestInit) => {
    const request = new Request(input, init)
    return new URL(request.url).pathname.startsWith('/api/auth/')
      ? t.auth.handler(request, ip)
      : appRoute(request)
  }) as typeof fetch

  /** The system browser: its own cookies, the provider authorizes, stops at the app's redirect. */
  async function openAuthSession(url: string, redirect: string): Promise<string | null> {
    const jar = new Map<string, string>()
    let next = url
    for (let hop = 0; hop < 10; hop++) {
      if (next.startsWith(redirect)) return next
      const target = new URL(next)
      if (target.origin !== ORIGIN) {
        // At the provider: the person signs in and approves.
        const authorized = t.mock.authorize(target, providerUser)
        const back = new URL(`${ORIGIN}/api/auth/oauth/${t.mock.provider.id}/callback`)
        back.searchParams.set('code', authorized.code)
        back.searchParams.set('state', authorized.state)
        if (authorized.iss) back.searchParams.set('iss', authorized.iss)
        next = back.toString()
        continue
      }
      const cookie = [...jar].map(([name, value]) => `${name}=${value}`).join('; ')
      const response = await t.auth.handler(
        new Request(next, { headers: cookie ? { cookie } : {} }),
        ip,
      )
      for (const line of response.headers.getSetCookie()) {
        const [pair] = line.split(';')
        const [name, value] = pair!.split('=')
        jar.set(name!, value!)
      }
      const location = response.headers.get('location')
      if (!location) throw new Error(`browser stopped at ${next} (${response.status})`)
      next = location
    }
    throw new Error('too many redirects')
  }

  const client = createAuthClient({
    origin: ORIGIN,
    redirect: REDIRECT,
    fetch: fetchFake,
    tokenStore: {
      get: async () => stored,
      set: async (token) => {
        stored = token
      },
    },
    openAuthSession,
    randomVerifier: () => randomToken(32),
    challengeOf: challengeFor,
  })
  return { client, token: () => stored }
}

const native = { native: { enabled: true, redirects: [REDIRECT] } }

describe('mobile example client', () => {
  it('signs in with email and password, keeps the token, signs out', async () => {
    const t = await setupOAuth({}, native)
    await t.signUpVerified('ada@example.com')
    const { client, token } = device(t)
    expect(await client.session()).toBeNull()

    const result = await client.signInEmail({ email: 'ada@example.com', password: GOOD_PASSWORD })
    expect(result.status).toBe('signed-in')
    expect(token()).toBeTruthy()
    expect((await client.session())?.user.email).toBe('ada@example.com')

    await client.signOut()
    expect(token()).toBeNull()
    expect(await client.session()).toBeNull()
  })

  it('goes through the second step when the user has one', async () => {
    const t = await setupOAuth({}, native)
    const { cookie } = await t.passwordUser('ada@example.com')
    const { secret } = await enableFor(t, cookie)
    const { client, token } = device(t)
    const result = await client.signInEmail({ email: 'ada@example.com', password: GOOD_PASSWORD })
    expect(result.status).toBe('two-factor')
    expect(token()).toBeNull()
    if (result.status !== 'two-factor') return
    await client.verifyTwoFactor({ challenge: result.challenge, code: await codeFor(t, secret, 1) })
    expect(token()).toBeTruthy()
  })

  it('signs in with a provider through the system browser', async () => {
    const t = await setupOAuth({}, native)
    const { client, token } = device(t)
    const result = await client.signInWithProvider(t.mock.provider.id)
    expect(result.status).toBe('signed-in')
    expect(token()).toBeTruthy()
    expect((await client.session())?.user.email).toBe('ada@example.com')
  })

  it('links a provider account, then the app route calls the provider with it', async () => {
    const t = await setupOAuth({}, native)
    await t.signUpVerified('ada@example.com')
    const { client, token } = device(t, { sub: 'gh-9', email: 'ada-gh@example.com', name: 'Ada' })
    await client.signInEmail({ email: 'ada@example.com', password: GOOD_PASSWORD })
    const before = token()

    // Before the link the app route answers the vault's code, which the client surfaces.
    await expect(client.api('/api/repos')).rejects.toMatchObject({ code: 'ACCOUNT_NOT_FOUND' })

    const account = await client.linkProvider(t.mock.provider.id)
    expect(account.provider).toBe(t.mock.provider.id)
    expect(token()).not.toBe(before) // linking renews the session
    expect(await client.api<string[]>('/api/repos')).toHaveLength(1)
  })

  it('reports a closed browser and a provider refusal as error codes', async () => {
    const closed = createAuthClient({
      origin: ORIGIN,
      redirect: REDIRECT,
      fetch: (() => {
        throw new Error('not reached')
      }) as never,
      tokenStore: { get: async () => null, set: async () => {} },
      openAuthSession: async () => null,
      randomVerifier: () => randomToken(32),
      challengeOf: challengeFor,
    })
    await expect(closed.signInWithProvider('mock')).rejects.toMatchObject({ code: 'CANCELLED' })

    const refused = createAuthClient({
      origin: ORIGIN,
      redirect: REDIRECT,
      fetch: (() => {
        throw new Error('not reached')
      }) as never,
      tokenStore: { get: async () => null, set: async () => {} },
      openAuthSession: async () => `${REDIRECT}?error=OAUTH_PROVIDER_ERROR`,
      randomVerifier: () => randomToken(32),
      challengeOf: challengeFor,
    })
    const error = await refused.signInWithProvider('mock').catch((e: unknown) => e)
    expect(error).toBeInstanceOf(AuthClientError)
    expect((error as AuthClientError).code).toBe('OAUTH_PROVIDER_ERROR')
  })
})
