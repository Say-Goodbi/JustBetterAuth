/**
 * The app's side of JustBetterAuth's native API, in plain TypeScript: no React Native import, so
 * the library's test suite runs it against a real server. `auth.ts` wires it to Expo.
 *
 * Every call says `x-jba-client: native`; once signed in it sends `Authorization: Bearer`. Any
 * answer that carries `sessionToken` replaces the stored one (sign-in, two-step, link, ...).
 */

export interface PublicUser {
  id: string
  email: string
  name: string | null
  twoFactorEnabled: boolean
}

export interface PublicAccount {
  id: string
  provider: string
  label: string | null
}

export type SignInResult =
  | { status: 'signed-in'; user: PublicUser }
  | { status: 'two-factor'; challenge: string }

export interface AuthClientOptions {
  /** The server's origin, as the device reaches it: `http://127.0.0.1:3000`, `https://api.example.com`. */
  origin: string
  /** Where the auth routes are mounted. Default `/api/auth`. */
  basePath?: string
  /** This app's redirect, listed in the server's `native.redirects`: `jbaexample://auth`. */
  redirect: string
  fetch: typeof fetch
  /** Keychain / Keystore. */
  tokenStore: { get(): Promise<string | null>; set(token: string | null): Promise<void> }
  /** Opens `url` in the system browser; resolves with the URL it came back to, or null if closed. */
  openAuthSession(url: string, redirect: string): Promise<string | null>
  /** 32 random bytes, base64url: a PKCE verifier. */
  randomVerifier(): string
  /** base64url(SHA-256(verifier)): the PKCE challenge. */
  challengeOf(verifier: string): Promise<string>
}

export class AuthClientError extends Error {
  constructor(
    readonly code: string,
    readonly status: number,
  ) {
    super(code)
    this.name = 'AuthClientError'
  }
}

export function createAuthClient(options: AuthClientOptions) {
  const authBase = `${options.origin}${options.basePath ?? '/api/auth'}`

  async function request<T>(url: string, method: string, body?: unknown): Promise<T> {
    const token = await options.tokenStore.get()
    const response = await options.fetch(url, {
      method,
      headers: {
        'x-jba-client': 'native',
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
    const text = await response.text()
    const json = text ? (JSON.parse(text) as Record<string, unknown> | null) : null
    if (!response.ok) {
      // The auth routes answer { error: { code } }; the app's Nuxt routes { data: { code } }.
      const failure = json as { error?: { code?: string }; data?: { code?: string } } | null
      const code = failure?.error?.code ?? failure?.data?.code ?? 'INTERNAL'
      if (response.status === 401 && code === 'UNAUTHENTICATED') await options.tokenStore.set(null)
      throw new AuthClientError(code, response.status)
    }
    if (json && typeof json.sessionToken === 'string') {
      await options.tokenStore.set(json.sessionToken)
    }
    return json as T
  }

  const auth = <T>(method: string, path: string, body?: unknown) =>
    request<T>(`${authBase}${path}`, method, body)

  function signInAnswer(answer: {
    user?: PublicUser
    twoFactorRequired?: boolean
    challenge?: string
  }): SignInResult {
    if (answer.twoFactorRequired && answer.challenge) {
      return { status: 'two-factor', challenge: answer.challenge }
    }
    return { status: 'signed-in', user: answer.user! }
  }

  /** Runs a flow in the system browser and returns the code its redirect carries. */
  async function browserCode(startUrl: string): Promise<string> {
    const back = await options.openAuthSession(startUrl, options.redirect)
    if (!back) throw new AuthClientError('CANCELLED', 0)
    const url = new URL(back)
    const error = url.searchParams.get('error')
    if (error) throw new AuthClientError(error, 400)
    const code = url.searchParams.get('code')
    if (!code) throw new AuthClientError('OAUTH_STATE_INVALID', 400)
    return code
  }

  return {
    /** The signed-in user, or null (also when the stored token expired or was revoked). */
    async session(): Promise<{ user: PublicUser } | null> {
      if (!(await options.tokenStore.get())) return null
      return auth<{ user: PublicUser } | null>('GET', '/session')
    },

    async signUp(input: { email: string; password: string }): Promise<void> {
      await auth('POST', '/sign-up/email', input)
    },

    async signInEmail(input: { email: string; password: string }): Promise<SignInResult> {
      return signInAnswer(await auth('POST', '/sign-in/email', input))
    },

    async verifyTwoFactor(input: { challenge: string; code: string }): Promise<PublicUser> {
      const answer = await auth<{ user: PublicUser }>('POST', '/two-factor/verify', input)
      return answer.user
    },

    /** Provider sign-in in the system browser, finished with this app's PKCE verifier. */
    async signInWithProvider(provider: string): Promise<SignInResult> {
      const verifier = options.randomVerifier()
      const start = new URL(`${authBase}/oauth/${encodeURIComponent(provider)}/start`)
      start.searchParams.set('redirect', options.redirect)
      start.searchParams.set('codeChallenge', await options.challengeOf(verifier))
      const code = await browserCode(start.toString())
      return signInAnswer(await auth('POST', '/oauth/exchange', { code, codeVerifier: verifier }))
    },

    /** Links a provider account for the vault; the user must be signed in. */
    async linkProvider(provider: string, scopes: string[] = []): Promise<PublicAccount> {
      const verifier = options.randomVerifier()
      const { url } = await auth<{ url: string }>(
        'POST',
        `/oauth/${encodeURIComponent(provider)}/native-link`,
        {
          redirect: options.redirect,
          codeChallenge: await options.challengeOf(verifier),
          ...(scopes.length ? { scopes: scopes.join(' ') } : {}),
        },
      )
      const code = await browserCode(url)
      const answer = await auth<{ account: PublicAccount }>('POST', '/oauth/exchange', {
        code,
        codeVerifier: verifier,
      })
      return answer.account
    },

    async signOut(): Promise<void> {
      try {
        await auth('POST', '/sign-out', {})
      } finally {
        await options.tokenStore.set(null)
      }
    },

    /** Calls one of the app's own API routes (`/api/repos`) with the session. */
    api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
      return request<T>(`${options.origin}${path}`, method, body)
    },
  }
}

export type AuthClient = ReturnType<typeof createAuthClient>
