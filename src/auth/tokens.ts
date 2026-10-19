import type { Clock } from '../core/clock'
import { sha256 } from '../crypto/hash'
import { randomToken, uuidv7 } from '../crypto/random'
import type { Storage, VerificationType } from '../storage/types'

/**
 * Creates a single-use emailed token. Only its SHA-256 is stored. A user has at most one live
 * token per type: issuing a new one invalidates the previous one.
 */
export async function issueToken(
  storage: Storage,
  clock: Clock,
  input: { userId: string; type: VerificationType; ttlSeconds: number },
): Promise<{ token: string; expiresAt: Date }> {
  const now = clock()
  const token = randomToken(32)
  const expiresAt = new Date(now.getTime() + input.ttlSeconds * 1000)
  await storage.verifications.deleteByUser(input.userId, input.type)
  await storage.verifications.create({
    id: uuidv7(now.getTime()),
    userId: input.userId,
    type: input.type,
    tokenHash: await sha256(token),
    expiresAt,
    consumedAt: null,
    createdAt: now,
  })
  return { token, expiresAt }
}

/** The userId the token was issued to, once. Null for unknown, used or expired tokens. */
export async function consumeToken(
  storage: Storage,
  clock: Clock,
  token: string,
  type: VerificationType,
): Promise<string | null> {
  const row = await storage.verifications.consumeByTokenHash(await sha256(token), type, clock())
  return row?.userId ?? null
}
