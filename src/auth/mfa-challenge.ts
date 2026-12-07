import { z } from 'zod'
import { randomToken } from '../crypto/random'
import type { Kv } from '../kv/types'

/** What the second step needs to finish a sign-in that the first step started. Lives only in the Kv. */
const challengeSchema = z.object({
  userId: z.string(),
  /** How the first factor was proven: `password` or `oauth:<provider>`. */
  method: z.string(),
  /** Where to send the browser afterwards (OAuth sign-ins). */
  returnTo: z.string().optional(),
  createdAt: z.number(),
})

export type MfaChallenge = z.infer<typeof challengeSchema>

export const MFA_CHALLENGE_TTL_MS = 5 * 60 * 1000
/** Wrong codes allowed on one challenge; the next attempt kills it. */
export const MFA_MAX_ATTEMPTS = 5

const ID_PATTERN = /^[A-Za-z0-9_-]{16,128}$/
const key = (id: string) => `mfa:${id}`
const attemptsKey = (id: string) => `mfa-attempts:${id}`

export async function createChallenge(
  kv: Kv,
  challenge: Omit<MfaChallenge, 'createdAt'>,
  now: Date,
  ttlMs = MFA_CHALLENGE_TTL_MS,
): Promise<string> {
  const id = randomToken(32)
  const record: MfaChallenge = { ...challenge, createdAt: now.getTime() }
  await kv.set(key(id), JSON.stringify(record), ttlMs)
  return id
}

/** The challenge, still usable, or null (unknown, expired, used, malformed). */
export async function readChallenge(kv: Kv, id: string): Promise<MfaChallenge | null> {
  if (!ID_PATTERN.test(id)) return null
  const raw = await kv.get(key(id))
  if (raw === null) return null
  try {
    const parsed = challengeSchema.safeParse(JSON.parse(raw))
    return parsed.success ? parsed.data : null
  } catch {
    return null
  }
}

/**
 * Claims one answer on the challenge before the answer is checked: one atomic increment, so answers
 * sent all at once cannot each see "attempts left" and exceed the cap. Null when every attempt is
 * used (the challenge is then destroyed); `last` tells the caller to destroy it on a wrong answer.
 */
export async function claimAttempt(
  kv: Kv,
  id: string,
  ttlMs = MFA_CHALLENGE_TTL_MS,
): Promise<{ last: boolean } | null> {
  const attempt = await kv.incr(attemptsKey(id), ttlMs)
  if (attempt > MFA_MAX_ATTEMPTS) {
    await destroyChallenge(kv, id)
    return null
  }
  return { last: attempt === MFA_MAX_ATTEMPTS }
}

export async function destroyChallenge(kv: Kv, id: string): Promise<void> {
  await kv.del(key(id))
  await kv.del(attemptsKey(id))
}

/** Uses the challenge up: exactly one caller gets it, however many answer at once. */
export async function takeChallenge(kv: Kv, id: string): Promise<MfaChallenge | null> {
  if (!ID_PATTERN.test(id)) return null
  const raw = await kv.getDel(key(id))
  await kv.del(attemptsKey(id))
  if (raw === null) return null
  try {
    const parsed = challengeSchema.safeParse(JSON.parse(raw))
    return parsed.success ? parsed.data : null
  } catch {
    return null
  }
}
