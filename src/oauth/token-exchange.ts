import { z } from 'zod'
import { AuthError } from '../core/errors'
import { requestJson } from './http'
import type { Http, OAuthProvider, TokenSet } from './provider'

const tokenResponse = z.object({
  access_token: z.string().min(1),
  token_type: z.string(),
  refresh_token: z.string().min(1).optional(),
  id_token: z.string().min(1).optional(),
  expires_in: z
    .union([z.number().finite().min(0), z.string().regex(/^\d+$/).transform(Number)])
    .optional(),
  scope: z.string().optional(),
})

const ERROR_CODE = /^[A-Za-z0-9_.-]{1,64}$/

/** The provider's own `error` code, if it looks like one. Descriptions are never passed on. */
export function providerErrorCode(json: unknown): string | undefined {
  if (typeof json !== 'object' || json === null) return undefined
  const code = (json as Record<string, unknown>).error
  return typeof code === 'string' ? (ERROR_CODE.test(code) ? code : 'unknown') : undefined
}

/** Maps a failed token-endpoint answer: `invalid_grant` style errors are the user's, 5xx is ours to retry. */
export function tokenEndpointError(status: number, json: unknown): AuthError {
  if (status >= 500) return new AuthError('PROVIDER_UNAVAILABLE')
  return new AuthError('OAUTH_PROVIDER_ERROR', undefined, {
    providerError: providerErrorCode(json) ?? 'unknown',
  })
}

const encode = (value: string) => encodeURIComponent(value).replace(/%20/g, '+')

/** Client authentication as the provider's definition says; the secret is only ever in the request. */
export function clientAuthentication(
  provider: OAuthProvider,
  body: URLSearchParams,
  headers: Headers,
): void {
  const { id, secret } = provider.client
  if (!provider.token.sendSecret) {
    body.set('client_id', id)
  } else if (provider.token.authMethod === 'client_secret_basic') {
    headers.set('authorization', `Basic ${btoa(`${encode(id)}:${encode(secret)}`)}`)
  } else {
    body.set('client_id', id)
    body.set('client_secret', secret)
  }
}

const BEARER = /^bearer$/i
const MAX_LIFETIME_SECONDS = 365 * 24 * 3600

/** Normalizes a successful token response; `requestedScopes` is the fallback when none is reported. */
export function parseTokenResponse(
  provider: OAuthProvider,
  json: unknown,
  requestedScopes: string[],
): TokenSet {
  const parsed = tokenResponse.safeParse(json)
  if (!parsed.success || !BEARER.test(parsed.data.token_type)) {
    throw new AuthError('OAUTH_PROVIDER_ERROR', undefined, { providerError: 'invalid_response' })
  }
  const data = parsed.data
  // An absent `scope` means what was requested (RFC 6749 5.1); a present but empty one means nothing.
  const named = provider.token.reportedScope
  const reported = data.scope
    ?.split(/[\s,]+/)
    .filter((scope) => scope !== '')
    .map((scope) => (named ? named(scope, requestedScopes) : scope))
  return {
    accessToken: data.access_token,
    ...(data.refresh_token ? { refreshToken: data.refresh_token } : {}),
    ...(data.id_token ? { idToken: data.id_token } : {}),
    ...(data.expires_in === undefined
      ? {}
      : { expiresInSeconds: Math.min(Math.floor(data.expires_in), MAX_LIFETIME_SECONDS) }),
    scopes: reported ?? requestedScopes,
  }
}

export interface ExchangeInput {
  provider: OAuthProvider
  code: string
  verifier: string
  redirectUri: string
  /** Scopes the authorization request asked for (used when the response reports none). */
  requestedScopes: string[]
  http: Http
}

/** Authorization code to tokens. The PKCE verifier is always sent. */
export async function exchangeCode(input: ExchangeInput): Promise<TokenSet> {
  const { provider } = input
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code: input.code,
    redirect_uri: input.redirectUri,
    code_verifier: input.verifier,
  })
  for (const [key, value] of Object.entries(provider.token.extraParams ?? {})) {
    if (!body.has(key)) body.set(key, value)
  }
  const headers = new Headers({
    'content-type': 'application/x-www-form-urlencoded',
    accept: 'application/json',
  })
  clientAuthentication(provider, body, headers)

  const { status, json } = await requestJson(input.http, provider.token.url, {
    method: 'POST',
    headers,
    body,
  })
  // Some providers (GitHub) answer 200 with an `error` field.
  if (status < 200 || status >= 300 || providerErrorCode(json) !== undefined) {
    throw tokenEndpointError(status, json)
  }
  return parseTokenResponse(provider, json, input.requestedScopes)
}
