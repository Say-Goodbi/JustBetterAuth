import { createMockProvider, type MockProviderOptions, type MockUser } from '../../src/testing'
import type { AuthOptions } from '../../src/auth/types'
import type { OAuthProvider } from '../../src/oauth/provider'
import { GOOD_PASSWORD, setup } from './helpers'

export { GOOD_PASSWORD }

type Mock = Awaited<ReturnType<typeof createMockProvider>>
type Tester = ReturnType<typeof setup>

/** An auth instance wired to an in-process OAuth provider; the browser is played by the helpers. */
export async function setupOAuth(
  options: MockProviderOptions = {},
  overrides: Partial<AuthOptions> = {},
  extraProviders: OAuthProvider[] = [],
) {
  let tester: Tester | undefined
  const mock = await createMockProvider({ clock: () => tester!.clock.now(), ...options })
  tester = setup({
    providers: [mock.provider, ...extraProviders],
    fetch: mock.fetch as never,
    ...overrides,
  })
  const t = tester

  const cookiesOf = (response: Response) =>
    response.headers.getSetCookie().map((line) => line.split(';')[0]!)
  const cookieNamed = (response: Response, name: string) =>
    cookiesOf(response).find((cookie) => cookie.startsWith(`${name}=`))

  /** `GET /oauth/mock/start`; returns the provider URL and the flow cookie the browser would hold. */
  async function start(query = '', cookie?: string) {
    const result = await t.call(
      'GET',
      `/oauth/${mock.provider.id}/start${query}`,
      cookie ? { cookie } : {},
    )
    const location = result.response.headers.get('location')
    return {
      ...result,
      location: location ? new URL(location) : undefined,
      flowCookie: cookieNamed(result.response, 'jba_flow'),
    }
  }

  /** `GET /oauth/mock/callback` with what the provider sent the browser back with. */
  async function callback(
    params: Record<string, string | undefined>,
    cookie?: string,
    ip?: string,
  ) {
    const query = new URLSearchParams(
      Object.entries(params).filter((entry): entry is [string, string] => entry[1] !== undefined),
    )
    return t.call('GET', `/oauth/${mock.provider.id}/callback?${query}`, {
      ...(cookie ? { cookie } : {}),
      ...(ip ? { ip } : {}),
    })
  }

  /** The whole dance: start, the provider authorizes `user`, callback. */
  async function signIn(user?: MockUser, query = '', cookie?: string) {
    const started = await start(query, cookie)
    const authorized = mock.authorize(started.location!, user)
    const joined = [started.flowCookie, cookie].filter(Boolean).join('; ')
    const result = await callback(
      { code: authorized.code, state: authorized.state, iss: authorized.iss },
      joined,
    )
    return {
      started,
      authorized,
      ...result,
      sessionCookie: cookieNamed(result.response, 'jba_session'),
    }
  }

  /** A password user, signed in; returns the session cookie. */
  async function passwordUser(email = 'ada@example.com') {
    const user = await t.signUpVerified(email)
    const { response } = await t.call('POST', '/sign-in/email', {
      body: { email, password: GOOD_PASSWORD },
      ip: `198.51.100.${(email.length % 200) + 1}`,
    })
    return { user, cookie: t.cookieOf(response) }
  }

  /** Links provider account `sub` to the signed-in user; returns the rotated session cookie. */
  async function link(cookie: string, sub: string, query = '') {
    const started = await start(`?intent=link${query}`, cookie)
    const authorized = mock.authorize(started.location!, {
      sub,
      email: `${sub}@provider.example`,
      name: sub,
    })
    const result = await callback(
      { code: authorized.code, state: authorized.state, iss: authorized.iss },
      `${started.flowCookie}; ${cookie}`,
    )
    return { ...result, sessionCookie: cookieNamed(result.response, 'jba_session') ?? cookie }
  }

  return { ...t, mock: mock as Mock, start, callback, signIn, cookieNamed, passwordUser, link }
}
