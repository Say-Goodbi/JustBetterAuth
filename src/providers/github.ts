import { z } from 'zod'
import { AuthError } from '../core/errors'
import { requestJson } from '../oauth/http'
import {
  assertValidProvider,
  type Http,
  type OAuthProvider,
  type TokenSet,
} from '../oauth/provider'

export interface GithubOptions {
  /** `false` leaves this provider out (its routes answer 404). Default true. */
  enabled?: boolean
  clientId: string
  clientSecret: string
  /** Added to `read:user user:email`. */
  scopes?: string[]
}

const userSchema = z.object({
  id: z.number().int(),
  login: z.string(),
  name: z.string().nullish(),
  avatar_url: z.string().nullish(),
})
const emailsSchema = z.array(
  z.object({ email: z.string(), primary: z.boolean(), verified: z.boolean() }),
)

interface GithubRaw {
  user: z.infer<typeof userSchema>
  emails: z.infer<typeof emailsSchema>
}

const API_HEADERS = {
  accept: 'application/vnd.github+json',
  'x-github-api-version': '2022-11-28',
  'user-agent': 'justbetterauth',
}

const primaryVerified = (raw: GithubRaw) =>
  raw.emails.find((entry) => entry.primary && entry.verified)?.email

/**
 * GitHub (OAuth App). Identity is the numeric user id. The email comes from `/user/emails` and
 * counts only when it is the primary address and GitHub has verified it.
 */
export function github(options: GithubOptions): OAuthProvider {
  const provider: OAuthProvider = {
    ...(options.enabled === false ? { enabled: false } : {}),
    id: 'github',
    label: 'GitHub',
    client: { id: options.clientId, secret: options.clientSecret },
    authorization: {
      url: 'https://github.com/login/oauth/authorize',
      defaultScopes: ['read:user', 'user:email', ...(options.scopes ?? [])],
      // GitHub's account picker, for a person signed in there who wants to link another account.
      params: (context): Record<string, string> =>
        context.selectAccount ? { prompt: 'select_account' } : {},
    },
    token: {
      url: 'https://github.com/login/oauth/access_token',
      authMethod: 'client_secret_post',
      sendSecret: true,
    },
    // A token from an app with "expire user authorization tokens" on lasts 8 hours and comes with a
    // refresh token that rotates; one from an app without it never expires and has none, so it never
    // reaches the refresh. Whether expiry is on is GitHub's setting, not ours: always refresh.
    refresh: { supported: true, rotation: 'always', sendScope: false, offlineRequest: null },
    identity: {
      kind: 'userinfo',
      async fetch(tokens: TokenSet, http: Http) {
        const headers = { ...API_HEADERS, authorization: `Bearer ${tokens.accessToken}` }
        const userResponse = await requestJson(http, 'https://api.github.com/user', { headers })
        if (userResponse.status >= 500) throw new AuthError('PROVIDER_UNAVAILABLE')
        const user = userSchema.safeParse(userResponse.json)
        if (userResponse.status !== 200 || !user.success) {
          throw new AuthError('OAUTH_PROVIDER_ERROR', undefined, {
            providerError: 'invalid_profile',
          })
        }
        const emailResponse = await requestJson(http, 'https://api.github.com/user/emails', {
          headers,
        })
        if (emailResponse.status >= 500) throw new AuthError('PROVIDER_UNAVAILABLE')
        // Without the `user:email` scope GitHub answers 403 or 404: no trusted email, not a failure.
        const emails = emailsSchema.safeParse(emailResponse.json)
        return {
          user: user.data,
          emails: emailResponse.status === 200 && emails.success ? emails.data : [],
        }
      },
    },
    toIdentity(raw) {
      const { user } = raw as GithubRaw
      const email = primaryVerified(raw as GithubRaw)
      return {
        accountId: String(user.id),
        ...(email ? { email } : {}),
        name: user.name ?? user.login,
        ...(user.avatar_url ? { image: user.avatar_url } : {}),
        profile: { login: user.login, ...(user.avatar_url ? { avatarUrl: user.avatar_url } : {}) },
      }
    },
    emailTrust: (raw) => primaryVerified(raw as GithubRaw) !== undefined,
    revoke: {
      url: `https://api.github.com/applications/${options.clientId}/grant`,
      method: 'DELETE',
      buildRequest: (token, _kind, self) => ({
        method: 'DELETE',
        headers: {
          ...API_HEADERS,
          authorization: `Basic ${btoa(`${self.client.id}:${self.client.secret}`)}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ access_token: token }),
      }),
    },
  }
  assertValidProvider(provider)
  return provider
}
