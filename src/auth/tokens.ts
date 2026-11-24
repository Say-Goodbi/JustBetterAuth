import type { Clock } from '../core/clock'
import { sha256 } from '../crypto/hash'
import { randomToken, uuidv7 } from '../crypto/random'
import type { Storage, User, VerificationType } from '../storage/types'
import type { Deps } from './types'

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

/**
 * Issues a fresh emailed link for a known user and mails it, off the response path. The routes that
 * call this answer the same for unknown addresses, which do no database writes: awaiting the token
 * write here would make a registered address measurably slower to answer than an unknown one.
 */
export function mailLinkInBackground(
  deps: Deps,
  user: Pick<User, 'id' | 'email' | 'name'>,
  type: VerificationType,
): void {
  const { pages, emailPassword } = deps.config
  const [page, ttlSeconds] =
    type === 'verify_email'
      ? [pages.verifyEmail, emailPassword.verificationTtlSeconds]
      : [pages.resetPassword, emailPassword.resetTtlSeconds]
  void issueToken(deps.storage, deps.clock, { userId: user.id, type, ttlSeconds })
    .then((issued) => {
      const url = new URL(page, deps.config.baseUrl)
      url.searchParams.set('token', issued.token)
      deps.sendEmail({
        type,
        to: user.email,
        user: { id: user.id, ...(user.name ? { name: user.name } : {}) },
        url: url.toString(),
        expiresAt: issued.expiresAt,
      })
    })
    .catch((error: unknown) =>
      deps.logger.log('error', 'email.link_failed', {
        type,
        name: error instanceof Error ? error.name : typeof error,
      }),
    )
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
