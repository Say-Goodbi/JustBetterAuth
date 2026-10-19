import { AuthError } from '../core/errors'
import { normalizeEmail } from '../core/email'
import { uuidv7 } from '../crypto/random'
import type { ExternalIdentity, TokenSet } from '../oauth/provider'
import type { Account } from '../storage/types'
import type { Deps } from './types'

// Control characters (a NUL breaks Postgres text and jsonb), C1 controls, zero-width and
// bidirectional formatting characters (they let a display name impersonate another).
// eslint-disable-next-line no-control-regex
const UNSAFE =
  /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u00ad\u180e\u2028\u2029\u2060-\u2064\u2066-\u2069\ufeff]/g

const clean = (value: string) => value.replace(UNSAFE, '').trim()

/** Text typed by a person or sent by a provider, without characters that cannot be stored or that disguise it. */
export const cleanText = clean

function cleanDeep(value: unknown): unknown {
  if (typeof value === 'string') return clean(value)
  if (Array.isArray(value)) return value.map(cleanDeep)
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(
      Object.entries(value).map(([key, inner]) => [clean(key), cleanDeep(inner)]),
    )
  }
  return value
}

const cutAtCodePoint = (text: string, max: number) => [...text].slice(0, max).join('')

/**
 * Text from a provider is untrusted input. It is cleaned before anything else sees it (so the
 * `authorize.signIn` veto and the decision order work on what will be stored): unsafe characters
 * are removed, the name is cut to 100 characters, an avatar must be an https URL, and the email is
 * normalized. An email that had to be altered, or that is not a valid address, is no longer the
 * address the provider vouched for: it is dropped as unverified. An account id with unsafe
 * characters is refused outright, since it cannot be stored as given.
 */
export function cleanIdentity(identity: ExternalIdentity): ExternalIdentity {
  const accountId = clean(identity.accountId)
  if (accountId === '' || accountId !== identity.accountId) {
    throw new AuthError('OAUTH_PROVIDER_ERROR', undefined, { providerError: 'invalid_response' })
  }

  let email: string | undefined
  let emailVerified = identity.emailVerified
  if (identity.email) {
    try {
      email = normalizeEmail(clean(identity.email))
      if (clean(identity.email) !== identity.email.trim()) emailVerified = false
    } catch {
      email = undefined
      emailVerified = false
    }
  } else {
    emailVerified = false
  }

  const name = identity.name ? cutAtCodePoint(clean(identity.name), 100) : ''
  const image = identity.image ? clean(identity.image) : ''
  return {
    accountId,
    emailVerified,
    ...(email ? { email } : {}),
    ...(name ? { name } : {}),
    ...(image.startsWith('https://') && URL.canParse(image) ? { image } : {}),
    profile: cleanDeep(identity.profile) as Record<string, unknown>,
  }
}

export interface SealedTokens {
  accessTokenEnc: Uint8Array
  refreshTokenEnc: Uint8Array | null
  encKeyVersion: number
  expiresAt: Date | null
  scopes: string[]
}

/**
 * Encrypts the tokens for the row `accountId` (the id is the AAD, so a ciphertext copied to another
 * row or column does not open). When the provider returned no new refresh token, the stored one is
 * kept, re-encrypted under the active key so one row never mixes key versions.
 */
export async function sealTokens(
  deps: Deps,
  accountId: string,
  tokens: TokenSet,
  previous?: Account,
): Promise<SealedTokens> {
  const { sealer } = deps.config
  const access = await sealer.seal({
    rowId: accountId,
    column: 'access',
    plaintext: tokens.accessToken,
  })

  let refreshToken = tokens.refreshToken
  if (!refreshToken && previous?.refreshTokenEnc) {
    try {
      refreshToken = await sealer.open({
        rowId: accountId,
        column: 'refresh',
        ciphertext: previous.refreshTokenEnc,
        keyVersion: previous.encKeyVersion,
      })
    } catch (error) {
      // The old token is unreadable (its key was retired, or the row is damaged). Linking again is
      // the way to recover such an account, so it must not fail on the very thing it repairs.
      if (!(error instanceof AuthError)) throw error
    }
  }
  const refresh = refreshToken
    ? await sealer.seal({ rowId: accountId, column: 'refresh', plaintext: refreshToken })
    : null

  return {
    accessTokenEnc: access.ciphertext,
    refreshTokenEnc: refresh?.ciphertext ?? null,
    encKeyVersion: access.keyVersion,
    expiresAt:
      tokens.expiresInSeconds === undefined
        ? null
        : new Date(deps.clock().getTime() + tokens.expiresInSeconds * 1000),
    scopes: tokens.scopes,
  }
}

/** A new account row, tokens sealed under its own id. */
export async function newAccount(
  deps: Deps,
  input: {
    userId: string
    provider: string
    identity: ExternalIdentity
    tokens: TokenSet
    isLoginIdentity: boolean
  },
): Promise<Account> {
  const now = deps.clock()
  const id = uuidv7(now.getTime())
  const sealed = await sealTokens(deps, id, input.tokens)
  const { identity } = input
  return {
    id,
    userId: input.userId,
    provider: input.provider,
    providerAccountId: identity.accountId,
    email: identity.email ?? null,
    emailTrusted: identity.emailVerified,
    label: identity.email ?? identity.name ?? identity.accountId,
    isLoginIdentity: input.isLoginIdentity,
    scopes: sealed.scopes,
    accessTokenEnc: sealed.accessTokenEnc,
    refreshTokenEnc: sealed.refreshTokenEnc,
    encKeyVersion: sealed.encKeyVersion,
    expiresAt: sealed.expiresAt,
    status: 'active',
    profile: identity.profile,
    createdAt: now,
    updatedAt: now,
    lastRefreshedAt: null,
  }
}
