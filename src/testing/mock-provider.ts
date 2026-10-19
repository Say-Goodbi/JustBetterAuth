import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose'
import type { Clock } from '../core/clock'
import { bytesToBase64Url, utf8 } from '../crypto/encoding'
import { sha256 } from '../crypto/hash'
import { randomToken } from '../crypto/random'
import { requestJson } from '../oauth/http'
import type { Claims, Http, OAuthProvider, TokenSet } from '../oauth/provider'

export const MOCK_ORIGIN = 'https://mock.test'

export interface MockUser {
  sub: string
  email?: string
  emailVerified?: boolean
  name?: string
}

export type IdTokenFault =
  'wrongNonce' | 'expired' | 'algNone' | 'wrongIssuer' | 'wrongAudience' | 'badSignature'

export interface MockProviderOptions {
  id?: string
  /** `oidc`: identity from an id_token. `userinfo`: identity from `GET /userinfo` (GitHub, Spotify style). */
  kind?: 'oidc' | 'userinfo'
  clientId?: string
  clientSecret?: string
  authMethod?: 'client_secret_post' | 'client_secret_basic'
  issParameterRequired?: boolean
  rotation?: 'never' | 'sometimes' | 'always'
  clock?: Clock
}

export interface MockCall {
  kind: 'token' | 'refresh' | 'jwks' | 'userinfo' | 'revoke'
  /** Form fields or headers worth asserting on. Never logged by the library. */
  params: Record<string, string>
}

export interface MockProvider {
  provider: OAuthProvider
  /** Serves the token, JWKS, userinfo and revoke endpoints in process. Hand it to the library as `fetch`. */
  fetch: Http
  /** Plays the browser: checks the authorization request and returns what the callback receives. */
  authorize(
    url: URL | string,
    user?: MockUser,
  ): { code: string; state: string; iss?: string; redirectUri: string }
  issueIdToken(claims?: Claims, fault?: IdTokenFault): Promise<string>
  calls: MockCall[]
  knobs: {
    /** Refresh tokens are replaced on every refresh (and the old one stops working). */
    rotateRefreshTokens: boolean
    emailVerified: boolean
    /** The `iss` parameter on the callback (RFC 9207). */
    issParameter: 'present' | 'omitted' | 'wrong'
    idTokenFault: IdTokenFault | undefined
    delayRefreshMs: number
    tokenTtlSeconds: number
  }
  failNextRefreshWith(failure: 'invalid_grant' | 503): void
  /** Makes the next `/token` call with a code fail the same way. */
  failNextTokenWith(failure: 'invalid_grant' | 503): void
  /** Which access tokens are currently valid. */
  validAccessTokens(): string[]
}

interface CodeGrant {
  challenge: string
  nonce: string | undefined
  scopes: string[]
  redirectUri: string
  user: MockUser
}

const DEFAULT_USER: MockUser = { sub: 'mock-user-1', email: 'ada@example.com', name: 'Ada' }

/** An in-process OAuth/OIDC provider that enforces what a real one does: PKCE, one-use codes, exact redirect URIs. */
export async function createMockProvider(options: MockProviderOptions = {}): Promise<MockProvider> {
  const clock = options.clock ?? (() => new Date())
  const clientId = options.clientId ?? 'mock-client'
  const clientSecret = options.clientSecret ?? 'mock-secret'
  const authMethod = options.authMethod ?? 'client_secret_post'
  const kind = options.kind ?? 'oidc'

  const { publicKey, privateKey } = await generateKeyPair('RS256', { extractable: true })
  const jwk: JWK = { ...(await exportJWK(publicKey)), kid: 'mock-key', alg: 'RS256', use: 'sig' }
  const other = await generateKeyPair('RS256')

  const calls: MockCall[] = []
  const knobs: MockProvider['knobs'] = {
    rotateRefreshTokens: (options.rotation ?? 'never') === 'always',
    emailVerified: true,
    issParameter: 'present',
    idTokenFault: undefined,
    delayRefreshMs: 0,
    tokenTtlSeconds: 3600,
  }
  let failRefresh: 'invalid_grant' | 503 | undefined
  let failToken: 'invalid_grant' | 503 | undefined
  let counter = 0

  const codes = new Map<string, CodeGrant>()
  const accessTokens = new Map<string, { user: MockUser; scopes: string[] }>()
  const refreshTokens = new Map<
    string,
    { user: MockUser; scopes: string[]; nonce: string | undefined }
  >()

  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  const oauthError = (error: string, status = 400) =>
    json({ error, error_description: `mock: ${error}` }, status)

  async function issueIdToken(claims: Claims = {}, fault = knobs.idTokenFault): Promise<string> {
    const now = Math.floor(clock().getTime() / 1000)
    const payload: Claims = {
      iss: fault === 'wrongIssuer' ? 'https://evil.test' : MOCK_ORIGIN,
      sub: DEFAULT_USER.sub,
      aud: fault === 'wrongAudience' ? 'someone-else' : clientId,
      iat: now,
      exp: fault === 'expired' ? now - 3600 : now + 300,
      ...claims,
    }
    if (fault === 'wrongNonce') payload.nonce = 'not-the-nonce'
    if (fault === 'algNone') {
      const part = (value: unknown) => bytesToBase64Url(utf8(JSON.stringify(value)))
      return `${part({ alg: 'none', typ: 'JWT' })}.${part(payload)}.`
    }
    return new SignJWT(payload as never)
      .setProtectedHeader({ alg: 'RS256', kid: 'mock-key' })
      .sign(fault === 'badSignature' ? other.privateKey : privateKey)
  }

  function mintTokens(
    user: MockUser,
    scopes: string[],
    nonce: string | undefined,
    refresh?: string,
  ) {
    counter++
    const accessToken = `mock-at-${counter}`
    accessTokens.set(accessToken, { user, scopes })
    let refreshToken = refresh
    if (!refreshToken || knobs.rotateRefreshTokens) {
      if (refresh) refreshTokens.delete(refresh)
      refreshToken = `mock-rt-${counter}`
      refreshTokens.set(refreshToken, { user, scopes, nonce })
    }
    return { accessToken, refreshToken }
  }

  async function authenticateClient(headers: Headers, form: URLSearchParams): Promise<boolean> {
    const basic = headers.get('authorization')
    if (basic?.startsWith('Basic ')) {
      const [id, secret] = atob(basic.slice(6)).split(':')
      const decode = (value = '') => decodeURIComponent(value.replace(/\+/g, ' '))
      return (
        authMethod === 'client_secret_basic' &&
        decode(id) === clientId &&
        decode(secret) === clientSecret
      )
    }
    return (
      authMethod === 'client_secret_post' &&
      form.get('client_id') === clientId &&
      form.get('client_secret') === clientSecret
    )
  }

  const mockFetch: Http = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    const headers = new Headers(init?.headers)
    const method = (init?.method ?? 'GET').toUpperCase()

    if (url.pathname === '/jwks') {
      calls.push({ kind: 'jwks', params: {} })
      return json({ keys: [jwk] })
    }

    if (url.pathname === '/token' && method === 'POST') {
      const form = new URLSearchParams(String(init?.body ?? ''))
      const grant = form.get('grant_type')
      calls.push({
        kind: grant === 'refresh_token' ? 'refresh' : 'token',
        params: Object.fromEntries(form),
      })
      if (!(await authenticateClient(headers, form))) return oauthError('invalid_client', 401)

      if (grant === 'authorization_code') {
        if (failToken) {
          const failure = failToken
          failToken = undefined
          return failure === 503 ? json({}, 503) : oauthError(failure)
        }
        const code = form.get('code') ?? ''
        const entry = codes.get(code)
        codes.delete(code) // one use, even when the rest of the request is wrong
        if (!entry) return oauthError('invalid_grant')
        if (form.get('redirect_uri') !== entry.redirectUri) return oauthError('invalid_grant')
        const verifier = form.get('code_verifier')
        if (!verifier || bytesToBase64Url(await sha256(verifier)) !== entry.challenge) {
          return oauthError('invalid_grant')
        }
        const { accessToken, refreshToken } = mintTokens(entry.user, entry.scopes, entry.nonce)
        const wantsIdToken = kind === 'oidc' && entry.scopes.includes('openid')
        return json({
          access_token: accessToken,
          token_type: 'Bearer',
          expires_in: knobs.tokenTtlSeconds,
          refresh_token: refreshToken,
          scope: entry.scopes.join(' '),
          ...(wantsIdToken
            ? {
                id_token: await issueIdToken({
                  sub: entry.user.sub,
                  ...(entry.user.email ? { email: entry.user.email } : {}),
                  email_verified: entry.user.emailVerified ?? knobs.emailVerified,
                  ...(entry.user.name ? { name: entry.user.name } : {}),
                  ...(entry.nonce ? { nonce: entry.nonce } : {}),
                }),
              }
            : {}),
        })
      }

      if (grant === 'refresh_token') {
        if (knobs.delayRefreshMs > 0) await new Promise((r) => setTimeout(r, knobs.delayRefreshMs))
        if (failRefresh) {
          const failure = failRefresh
          failRefresh = undefined
          return failure === 503 ? json({}, 503) : oauthError(failure)
        }
        const presented = form.get('refresh_token') ?? ''
        const entry = refreshTokens.get(presented)
        if (!entry) return oauthError('invalid_grant')
        const { accessToken, refreshToken } = mintTokens(
          entry.user,
          entry.scopes,
          entry.nonce,
          presented,
        )
        return json({
          access_token: accessToken,
          token_type: 'Bearer',
          expires_in: knobs.tokenTtlSeconds,
          scope: entry.scopes.join(' '),
          ...(knobs.rotateRefreshTokens ? { refresh_token: refreshToken } : {}),
        })
      }
      return oauthError('unsupported_grant_type')
    }

    if (url.pathname === '/userinfo') {
      const token = headers.get('authorization')?.replace(/^Bearer /i, '') ?? ''
      calls.push({ kind: 'userinfo', params: { authorization: token } })
      const entry = accessTokens.get(token)
      if (!entry) return json({ message: 'Bad credentials' }, 401)
      return json({
        id: entry.user.sub,
        ...(entry.user.email ? { email: entry.user.email } : {}),
        email_verified: entry.user.emailVerified ?? knobs.emailVerified,
        ...(entry.user.name ? { name: entry.user.name } : {}),
      })
    }

    if (url.pathname === '/revoke' && method === 'POST') {
      const form = new URLSearchParams(String(init?.body ?? ''))
      calls.push({ kind: 'revoke', params: Object.fromEntries(form) })
      const token = form.get('token') ?? ''
      accessTokens.delete(token)
      refreshTokens.delete(token)
      return new Response(null, { status: 200 })
    }

    return new Response('not found', { status: 404 })
  }

  const provider: OAuthProvider = {
    id: options.id ?? 'mock',
    label: 'Mock',
    client: { id: clientId, secret: clientSecret },
    authorization: {
      url: `${MOCK_ORIGIN}/authorize`,
      defaultScopes: kind === 'oidc' ? ['openid', 'email', 'profile'] : ['profile'],
      issuer: MOCK_ORIGIN,
      ...(options.issParameterRequired ? { issParameterRequired: true } : {}),
    },
    token: { url: `${MOCK_ORIGIN}/token`, authMethod, sendSecret: true },
    refresh: {
      supported: true,
      rotation: options.rotation ?? 'never',
      sendScope: false,
      offlineRequest: null,
    },
    identity:
      kind === 'oidc'
        ? {
            kind: 'oidc',
            jwksUri: `${MOCK_ORIGIN}/jwks`,
            algorithms: ['RS256'],
            issuer: MOCK_ORIGIN,
          }
        : {
            kind: 'userinfo',
            async fetch(tokens: TokenSet, http: Http) {
              const { json: body } = await requestJson(http, `${MOCK_ORIGIN}/userinfo`, {
                headers: { authorization: `Bearer ${tokens.accessToken}` },
              })
              return body
            },
          },
    toIdentity(raw) {
      const claims = raw as Claims
      const id = claims.sub ?? claims.id
      return {
        accountId: String(id),
        ...(typeof claims.email === 'string' ? { email: claims.email } : {}),
        ...(typeof claims.name === 'string' ? { name: claims.name } : {}),
        profile: {},
      }
    },
    emailTrust: (raw) => (raw as Claims).email_verified === true,
    revoke: {
      url: `${MOCK_ORIGIN}/revoke`,
      method: 'POST',
      buildRequest: (token) => ({
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token }),
      }),
    },
  }

  return {
    provider,
    fetch: mockFetch,
    calls,
    knobs,
    issueIdToken,
    failNextRefreshWith: (failure) => {
      failRefresh = failure
    },
    failNextTokenWith: (failure) => {
      failToken = failure
    },
    validAccessTokens: () => [...accessTokens.keys()],
    authorize(input, user = DEFAULT_USER) {
      const url = new URL(String(input))
      const get = (name: string) => url.searchParams.get(name)
      const must = (condition: boolean, message: string) => {
        if (!condition) throw new Error(`mock provider: invalid authorization request: ${message}`)
      }
      must(`${url.origin}${url.pathname}` === provider.authorization.url, 'wrong endpoint')
      must(get('response_type') === 'code', 'response_type must be code')
      must(get('client_id') === clientId, 'wrong client_id')
      must(get('code_challenge_method') === 'S256', 'code_challenge_method must be S256')
      must((get('code_challenge') ?? '').length >= 43, 'missing code_challenge')
      must((get('state') ?? '').length >= 16, 'state missing or too short')
      must(Boolean(get('redirect_uri')), 'missing redirect_uri')
      const scopes = (get('scope') ?? '').split(' ').filter(Boolean)
      if (scopes.includes('openid')) must(Boolean(get('nonce')), 'openid without nonce')

      const code = `mock-code-${randomToken(8)}`
      codes.set(code, {
        challenge: get('code_challenge')!,
        nonce: get('nonce') ?? undefined,
        scopes,
        redirectUri: get('redirect_uri')!,
        user,
      })
      return {
        code,
        state: get('state')!,
        redirectUri: get('redirect_uri')!,
        ...(knobs.issParameter === 'omitted'
          ? {}
          : { iss: knobs.issParameter === 'wrong' ? 'https://evil.test' : MOCK_ORIGIN }),
      }
    },
  }
}
