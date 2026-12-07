import { z } from 'zod'
import { AuthError } from '../core/errors'
import { requestJson } from '../oauth/http'
import {
  assertValidProvider,
  type Http,
  type OAuthProvider,
  type TokenSet,
} from '../oauth/provider'

export interface SpotifyOptions {
  /** `false` leaves this provider out (its routes answer 404). Default true. */
  enabled?: boolean
  clientId: string
  clientSecret: string
  /** Added to `user-read-email`, for example `user-read-currently-playing user-read-playback-state`. */
  scopes?: string[]
}

const profileSchema = z.object({
  id: z.string().min(1),
  display_name: z.string().nullish(),
  email: z.string().nullish(),
  images: z.array(z.object({ url: z.string().nullish() })).nullish(),
})

type SpotifyProfile = z.infer<typeof profileSchema>

/**
 * Spotify. Identity is the user id from `GET /v1/me`. The email Spotify returns is NOT verified, so
 * it never counts as trusted: a Spotify sign-in can create a new user (with an unverified email)
 * but can never be matched to an existing one by email.
 *
 * The token endpoint uses HTTP Basic client authentication together with the PKCE verifier (the
 * conservative reading of Spotify's docs; the provider spike confirms it). A new refresh
 * token is stored whenever Spotify returns one.
 */
export function spotify(options: SpotifyOptions): OAuthProvider {
  const provider: OAuthProvider = {
    ...(options.enabled === false ? { enabled: false } : {}),
    id: 'spotify',
    label: 'Spotify',
    client: { id: options.clientId, secret: options.clientSecret },
    authorization: {
      url: 'https://accounts.spotify.com/authorize',
      defaultScopes: ['user-read-email', ...(options.scopes ?? [])],
      params: (context) => ({
        ...(context.selectAccount ? { show_dialog: 'true' } : {}),
      }),
    },
    token: {
      url: 'https://accounts.spotify.com/api/token',
      authMethod: 'client_secret_basic',
      sendSecret: true,
    },
    refresh: { supported: true, rotation: 'sometimes', sendScope: false, offlineRequest: null },
    identity: {
      kind: 'userinfo',
      async fetch(tokens: TokenSet, http: Http) {
        const { status, json } = await requestJson(http, 'https://api.spotify.com/v1/me', {
          headers: { authorization: `Bearer ${tokens.accessToken}`, accept: 'application/json' },
        })
        if (status >= 500) throw new AuthError('PROVIDER_UNAVAILABLE')
        const profile = profileSchema.safeParse(json)
        if (status !== 200 || !profile.success) {
          throw new AuthError('OAUTH_PROVIDER_ERROR', undefined, {
            providerError: 'invalid_profile',
          })
        }
        return profile.data
      },
    },
    toIdentity(raw) {
      const profile = raw as SpotifyProfile
      const image = profile.images?.[0]?.url
      return {
        accountId: profile.id,
        ...(profile.email ? { email: profile.email } : {}),
        ...(profile.display_name ? { name: profile.display_name } : {}),
        ...(image ? { image } : {}),
        profile: image ? { avatarUrl: image } : {},
      }
    },
    // Spotify does not verify email addresses.
    emailTrust: () => false,
  }
  assertValidProvider(provider)
  return provider
}
