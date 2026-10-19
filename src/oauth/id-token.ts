import { createLocalJWKSet, decodeProtectedHeader, errors, jwtVerify, type JWTPayload } from 'jose'
import type { Clock } from '../core/clock'
import { AuthError } from '../core/errors'
import { bytesToBase64Url, utf8 } from '../crypto/encoding'
import { timingSafeEqual } from '../crypto/hash'
import type { JwksSource } from './jwks'
import { FORBIDDEN_ALGORITHMS, type Claims, type OAuthProvider } from './provider'

const CLOCK_TOLERANCE_SECONDS = 60
/** An id_token is verified moments after it was issued; one issued long ago is a replay. */
const MAX_TOKEN_AGE_SECONDS = 15 * 60

type Reason = 'malformed' | 'algorithm' | 'signature' | 'claims' | 'issuer' | 'nonce' | 'at_hash'

const invalid = (reason: Reason) => new AuthError('ID_TOKEN_INVALID', undefined, { reason })

export interface VerifyInput {
  provider: OAuthProvider
  idToken: string
  /** The nonce stored with the flow; the token must carry exactly this. */
  nonce: string
  /** When given, an `at_hash` claim in the token must match it. */
  accessToken?: string
  jwks: JwksSource
  clock: Clock
}

/**
 * OIDC Core 3.1.3.7 for the code flow. The algorithm must be one the provider declares (never
 * `none`, never `HS*`: a public key must not become an HMAC secret), the signature must verify
 * against the provider's keys, and `iss`, `aud`, `azp`, `exp`, `nbf`, `iat` and `nonce` must hold.
 * A failure says which family of check failed and nothing about the token itself.
 */
export async function verifyIdToken(input: VerifyInput): Promise<Claims> {
  const { provider } = input
  if (provider.identity.kind !== 'oidc') throw invalid('malformed')
  const { jwksUri, algorithms, issuer } = provider.identity
  // Defence in depth: a definition that skipped `assertValidProvider` must not weaken this.
  if (algorithms.some((algorithm) => FORBIDDEN_ALGORITHMS.test(algorithm)))
    throw invalid('algorithm')
  if (input.nonce === '') throw invalid('nonce')

  let header: ReturnType<typeof decodeProtectedHeader>
  try {
    header = decodeProtectedHeader(input.idToken)
  } catch {
    throw invalid('malformed')
  }
  if (typeof header.alg !== 'string' || !algorithms.includes(header.alg)) throw invalid('algorithm')

  const attempt = async (refresh: boolean): Promise<JWTPayload> => {
    const keys = createLocalJWKSet(await input.jwks.get(jwksUri, { refresh }))
    const { payload } = await jwtVerify(input.idToken, keys, {
      algorithms,
      audience: provider.client.id,
      clockTolerance: CLOCK_TOLERANCE_SECONDS,
      currentDate: input.clock(),
      requiredClaims: ['iss', 'sub', 'aud', 'exp', 'iat'],
    })
    return payload
  }

  let payload: JWTPayload
  try {
    try {
      payload = await attempt(false)
    } catch (error) {
      if (!(error instanceof errors.JWKSNoMatchingKey)) throw error
      payload = await attempt(true) // the provider may have rotated its keys
    }
  } catch (error) {
    if (error instanceof AuthError) throw error // the key source failed: not the token's fault
    if (
      error instanceof errors.JWSSignatureVerificationFailed ||
      error instanceof errors.JWKSNoMatchingKey
    ) {
      throw invalid('signature')
    }
    if (error instanceof errors.JOSEError && error.code.startsWith('ERR_JWT'))
      throw invalid('claims')
    if (error instanceof errors.JOSEAlgNotAllowed) throw invalid('algorithm')
    throw invalid('malformed')
  }

  const claims = payload as Claims
  const issuerOk = typeof issuer === 'function' ? issuer(claims) : claims.iss === issuer
  if (!issuerOk) throw invalid('issuer')
  if (typeof payload.sub !== 'string' || payload.sub === '' || payload.sub.length > 255) {
    throw invalid('claims')
  }
  if (Array.isArray(payload.aud) && payload.aud.length > 1 && claims.azp !== provider.client.id) {
    throw invalid('claims')
  }
  if (typeof claims.azp === 'string' && claims.azp !== provider.client.id) throw invalid('claims')
  const nowSeconds = input.clock().getTime() / 1000
  if (typeof payload.iat !== 'number') throw invalid('claims')
  if (payload.iat > nowSeconds + CLOCK_TOLERANCE_SECONDS) throw invalid('claims')
  if (payload.iat < nowSeconds - MAX_TOKEN_AGE_SECONDS - CLOCK_TOLERANCE_SECONDS)
    throw invalid('claims')
  if (typeof claims.nonce !== 'string' || !timingSafeEqual(utf8(claims.nonce), utf8(input.nonce))) {
    throw invalid('nonce')
  }
  if (typeof claims.at_hash === 'string' && input.accessToken !== undefined) {
    if (!(await atHashMatches(claims.at_hash, input.accessToken, header.alg)))
      throw invalid('at_hash')
  }
  return claims
}

function hashFor(alg: string): 'SHA-256' | 'SHA-384' | 'SHA-512' | null {
  if (/^(RS|PS|ES)256$/.test(alg)) return 'SHA-256'
  if (/^(RS|PS|ES)384$/.test(alg)) return 'SHA-384'
  if (/^(RS|PS|ES)512$/.test(alg) || alg === 'EdDSA') return 'SHA-512'
  return null
}

/** OIDC Core 3.1.3.6: base64url of the left half of the hash of the access token. */
async function atHashMatches(atHash: string, accessToken: string, alg: string): Promise<boolean> {
  const hash = hashFor(alg)
  if (!hash) return false
  const digest = new Uint8Array(await crypto.subtle.digest(hash, utf8(accessToken)))
  const expected = bytesToBase64Url(digest.slice(0, digest.length / 2))
  return timingSafeEqual(utf8(atHash), utf8(expected))
}
