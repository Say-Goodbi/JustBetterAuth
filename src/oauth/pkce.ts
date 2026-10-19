import { bytesToBase64Url } from '../crypto/encoding'
import { sha256 } from '../crypto/hash'
import { randomToken } from '../crypto/random'

/** RFC 7636 S256: verifier of 256 random bits, challenge = base64url(SHA-256(verifier)). */
export async function createPkce(): Promise<{ verifier: string; challenge: string }> {
  const verifier = randomToken(32)
  return { verifier, challenge: await challengeFor(verifier) }
}

export async function challengeFor(verifier: string): Promise<string> {
  return bytesToBase64Url(await sha256(verifier))
}
