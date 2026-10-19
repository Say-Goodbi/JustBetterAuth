import { AuthError } from '../core/errors'
import { requestJson } from './http'
import type { Http, OAuthProvider, TokenSet } from './provider'
import {
  clientAuthentication,
  parseTokenResponse,
  providerErrorCode,
  tokenEndpointError,
} from './token-exchange'

/** What a provider says when the refresh token itself is no good (revoked, expired, rotated away). */
// `interaction_required` / `consent_required` (Entra): the user must sign in or consent again.
const DEAD_TOKEN = new Set([
  'invalid_grant',
  'invalid_token',
  'bad_refresh_token',
  'interaction_required',
  'consent_required',
])

export interface RefreshInput {
  provider: OAuthProvider
  refreshToken: string
  /** The scopes currently granted: sent when the provider requires it, and kept when it reports none. */
  scopes: string[]
  http: Http
}

/**
 * The refresh grant. Outcomes the vault acts on:
 * - success: the new tokens (`refreshToken` only when the provider issued a new one);
 * - `NEEDS_REAUTH`: the provider rejected the refresh token (`invalid_grant`, `invalid_token`);
 *   the user has to connect the account again;
 * - `PROVIDER_UNAVAILABLE`: a 5xx or a transport failure: nothing about the account changed;
 * - `OAUTH_PROVIDER_ERROR`: any other refusal (for example `invalid_client`: our configuration).
 */
export async function refreshAccessToken(input: RefreshInput): Promise<TokenSet> {
  const { provider } = input
  if (!provider.refresh.supported) throw new AuthError('NEEDS_REAUTH')

  const body = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: input.refreshToken,
  })
  if (provider.refresh.sendScope && input.scopes.length > 0) {
    // Without `offline_access` (Entra) the answer may carry no new refresh token, which would make
    // the connection quietly age out: ask for the offline scopes again, whatever the grant listed.
    const sent = [...new Set([...input.scopes, ...(provider.refresh.offlineRequest?.scopes ?? [])])]
    body.set('scope', sent.join(provider.authorization.scopeSeparator ?? ' '))
  }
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
  const code = providerErrorCode(json)
  if (status < 200 || status >= 300 || code !== undefined) {
    // GitHub reports a dead refresh token with HTTP 200 and an `error` field.
    if (status < 500 && code !== undefined && DEAD_TOKEN.has(code))
      throw new AuthError('NEEDS_REAUTH')
    throw tokenEndpointError(status, json)
  }
  return parseTokenResponse(provider, json, input.scopes)
}
