import type { Clock } from '../core/clock'
import { AuthError } from '../core/errors'
import { sha256 } from '../crypto/hash'
import { randomToken, uuidv7 } from '../crypto/random'
import { StorageError, type Session, type Storage } from '../storage/types'

export interface SessionManagerOptions {
  storage: Storage
  clock: Clock
  idleTtlSeconds: number
  absoluteTtlSeconds: number
  freshSeconds: number
  /** Minimum time between writes of `lastSeenAt` / sliding expiry. Default 60. */
  touchIntervalSeconds?: number
  /** Most live sessions per user: a new one ends the least recently used beyond it. */
  maxPerUser?: number | undefined
  /** Told about each session ended by `maxPerUser`. */
  onEvicted?: (session: Session) => Promise<void>
}

export interface CreateSessionInput {
  userId: string
  amr: string[]
  ip?: string | null
  userAgent?: string | null
  /** True when a second factor was completed (or none is required for this user). */
  mfaVerified?: boolean
}

export interface IssuedSession {
  /** The raw cookie value. Shown once; only its hash is stored. */
  token: string
  session: Session
}

const MAX_TOKEN_LENGTH = 256

export interface SessionManager {
  create(input: CreateSessionInput): Promise<IssuedSession>
  /** Returns the live session for a cookie token, sliding its idle expiry, or null. */
  validate(token: string | null | undefined): Promise<Session | null>
  /** True when the session was created within `freshSeconds` (a "recent login"). */
  isFresh(session: Session): boolean
  /**
   * Replaces a live session with a new token (privilege change). The old token stops working.
   * Rotation is not a new login: the new session keeps the original `createdAt` (so it is not
   * "fresh") and the original absolute expiry (so rotating cannot extend the hard cap).
   * Throws UNAUTHENTICATED when the session was revoked or has expired.
   */
  rotate(session: Session, within?: Storage): Promise<IssuedSession>
  revoke(sessionId: string): Promise<void>
  revokeAll(userId: string, options?: { except?: string }): Promise<number>
}

export function createSessionManager(options: SessionManagerOptions): SessionManager {
  const { storage, clock } = options
  const idleMs = options.idleTtlSeconds * 1000
  const absoluteMs = options.absoluteTtlSeconds * 1000
  const freshMs = options.freshSeconds * 1000
  const touchMs = (options.touchIntervalSeconds ?? 60) * 1000

  const hashToken = (token: string) => sha256(token)

  async function issue(
    store: Storage,
    input: CreateSessionInput,
    carry?: { createdAt: Date; absoluteExpiresAt: Date },
  ): Promise<IssuedSession> {
    const now = clock()
    const token = randomToken(32)
    const absoluteExpiresAt = carry?.absoluteExpiresAt ?? new Date(now.getTime() + absoluteMs)
    const session = await store.sessions.create({
      id: uuidv7(now.getTime()),
      userId: input.userId,
      tokenHash: await hashToken(token),
      expiresAt: new Date(Math.min(now.getTime() + idleMs, absoluteExpiresAt.getTime())),
      absoluteExpiresAt,
      createdAt: carry?.createdAt ?? now,
      lastSeenAt: now,
      ip: input.ip ?? null,
      userAgent: input.userAgent ?? null,
      mfaVerifiedAt: input.mfaVerified ? now : null,
      amr: input.amr,
    })
    return { token, session }
  }

  /** The stored session for a token hash if it is still live. An expired row is deleted. */
  async function findLive(store: Storage, tokenHash: Uint8Array): Promise<Session | null> {
    const session = await store.sessions.byTokenHash(tokenHash)
    if (!session) return null
    const now = clock().getTime()
    if (session.expiresAt.getTime() <= now || session.absoluteExpiresAt.getTime() <= now) {
      await store.sessions.delete(session.id)
      return null
    }
    return session
  }

  return {
    async create(input) {
      const issued = await issue(storage, input)
      const max = options.maxPerUser
      if (max === undefined) return issued
      // ponytail: not atomic; two sign-ins at the same instant can leave one session over the cap
      // until the next sign-in. A per-user lock fixes it if that ever matters.
      const now = clock().getTime()
      const live = (await storage.sessions.listByUser(input.userId))
        .filter((s) => s.id !== issued.session.id && s.expiresAt.getTime() > now)
        .sort((a, b) => b.lastSeenAt.getTime() - a.lastSeenAt.getTime())
      for (const session of live.slice(max - 1)) {
        await storage.sessions.delete(session.id)
        await options.onEvicted?.(session)
      }
      return issued
    },

    async validate(token) {
      if (!token || token.length > MAX_TOKEN_LENGTH) return null
      const session = await findLive(storage, await hashToken(token))
      if (!session) return null

      // Slide the idle expiry, but write at most once per touch interval.
      const now = clock().getTime()
      if (now - session.lastSeenAt.getTime() < touchMs) return session
      try {
        return await storage.sessions.update(session.id, {
          lastSeenAt: new Date(now),
          expiresAt: new Date(Math.min(now + idleMs, session.absoluteExpiresAt.getTime())),
        })
      } catch (error) {
        // Revoked (logout, password change) between our read and this write: no session.
        if (error instanceof StorageError && error.code === 'not_found') return null
        throw error
      }
    },

    isFresh: (session) => clock().getTime() - session.createdAt.getTime() <= freshMs,

    async rotate(session, within) {
      // Checked outside the transaction so that deleting an expired row is not rolled back.
      if (!(await findLive(within ?? storage, session.tokenHash))) {
        throw new AuthError('UNAUTHENTICATED')
      }
      const swap = async (tx: Storage) => {
        // Re-read inside the transaction: a revoke may have landed since the check above.
        const current = await tx.sessions.byTokenHash(session.tokenHash)
        if (!current) throw new AuthError('UNAUTHENTICATED')
        const issued = await issue(
          tx,
          {
            userId: current.userId,
            amr: current.amr,
            ip: current.ip,
            userAgent: current.userAgent,
            mfaVerified: current.mfaVerifiedAt !== null,
          },
          { createdAt: current.createdAt, absoluteExpiresAt: current.absoluteExpiresAt },
        )
        await tx.sessions.delete(current.id)
        return issued
      }
      // Inside the caller's transaction when it has one, so the swap commits or rolls back with it.
      return within ? swap(within) : storage.transaction(swap)
    },

    revoke: (sessionId) => storage.sessions.delete(sessionId),

    revokeAll: (userId, revokeOptions) => storage.sessions.deleteByUser(userId, revokeOptions),
  }
}
