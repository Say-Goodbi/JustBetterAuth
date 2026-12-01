import {
  and,
  asc,
  count,
  desc,
  eq,
  gt,
  inArray,
  isNotNull,
  isNull,
  lt,
  lte,
  ne,
  or,
} from 'drizzle-orm'
import {
  StorageError,
  type Account,
  type AccountPatch,
  type AccountStatus,
  type Session,
  type SessionPatch,
  type Storage,
  type TwoFactor,
  type User,
  type UserPatch,
  type Verification,
  type VerificationType,
} from '../../storage/types'
import {
  jbaAccount,
  jbaBackupCode,
  jbaSession,
  jbaTwoFactor,
  jbaUser,
  jbaVerification,
} from './schema'
import type { PgDb } from './types'

export interface DrizzleStorageOptions {
  /**
   * Receives the original driver error before it is translated to a StorageError. The translated
   * error carries no query text or parameters (they can contain secrets); log the original here.
   */
  onError?: (error: unknown) => void
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const isUuid = (value: string) => UUID.test(value)

// SQLSTATE comes from the driver, possibly wrapped by Drizzle (`cause`).
function codeOf(error: unknown): string | undefined {
  let current: unknown = error
  for (let depth = 0; depth < 4 && current && typeof current === 'object'; depth++) {
    const code = (current as { code?: unknown }).code
    if (typeof code === 'string') return code
    current = (current as { cause?: unknown }).cause
  }
  return undefined
}

// An error that came out of the database layer (the driver, or Drizzle wrapping it) as opposed to
// the application's own code. Driver errors carry the SQL and its parameters, which can contain
// secrets, so every one of them is replaced by a sanitized StorageError.
function isDriverError(error: unknown): boolean {
  if (codeOf(error) !== undefined) return true
  const name = (error as { name?: unknown } | null)?.name
  return name === 'DrizzleQueryError' || name === 'PostgresError'
}

/**
 * Driver errors become StorageErrors with fixed messages. Anything that is not a driver error
 * (a bug, an error thrown by application code) passes through unchanged.
 *
 * - 23505 unique violation, 23P01 exclusion violation: `conflict`
 * - 23503 foreign-key violation: `not_found` (the referenced row is missing)
 * - 23502 NOT NULL, 23514 CHECK, any other 23xxx, and class 22 (data exception): `invalid`
 * - 25P02: an earlier statement in this transaction failed, so Postgres refuses everything else
 * - anything else (connection, timeout, deadlock, missing table...): `unavailable`
 */
function translate(error: unknown): unknown {
  if (error instanceof StorageError) return error
  if (!isDriverError(error)) return error
  const code = codeOf(error) ?? ''
  if (code === '23505' || code === '23P01')
    return new StorageError('conflict', 'unique constraint violated')
  if (code === '23503') return new StorageError('not_found', 'referenced row does not exist')
  if (/^2[23][0-9A-Z]{3}$/.test(code)) {
    return new StorageError('invalid', 'a value was rejected by the database')
  }
  if (code === '25P02') {
    return new StorageError(
      'unavailable',
      'the transaction was aborted by an earlier failed statement; a failed call cannot be recovered from inside the same transaction',
    )
  }
  return new StorageError('unavailable', 'storage operation failed')
}

const definedOnly = <T extends object>(patch: T): Partial<T> =>
  Object.fromEntries(Object.entries(patch).filter(([, value]) => value !== undefined)) as Partial<T>

const isEmpty = (patch: object) => Object.keys(patch).length === 0

// cleanup() deletes a backlog in short statements, so it never holds a long lock or a huge
// transaction (each batch commits on its own outside a transaction).
const CLEANUP_BATCH = 1000

async function deleteInBatches(deleteBatch: () => Promise<number>): Promise<number> {
  let total = 0
  for (;;) {
    const deleted = await deleteBatch()
    total += deleted
    if (deleted < CLEANUP_BATCH) return total
  }
}

type UserRow = typeof jbaUser.$inferSelect
type AccountRow = typeof jbaAccount.$inferSelect
type SessionRow = typeof jbaSession.$inferSelect
type VerificationRow = typeof jbaVerification.$inferSelect

// Column keys equal entity field names, so mapping only narrows the loosely typed text columns.
const toUser = (row: UserRow): User => row
const toAccount = (row: AccountRow): Account => ({ ...row, status: row.status as AccountStatus })
const toSession = (row: SessionRow): Session => row
const toVerification = (row: VerificationRow): Verification => ({
  ...row,
  type: row.type as VerificationType,
})

/**
 * Storage on Postgres through any Drizzle database. Concurrency-sensitive operations are single
 * statements (`UPDATE ... RETURNING` for one-time tokens), so they are atomic without locks.
 * `transaction` uses a Drizzle transaction; a nested call becomes a savepoint, so a failure in the
 * inner callback rolls back only the inner work.
 */
export function drizzleStorage(db: PgDb, options: DrizzleStorageOptions = {}): Storage {
  const run = async <T>(operation: () => Promise<T>): Promise<T> => {
    try {
      return await operation()
    } catch (error) {
      const translated = translate(error)
      if (translated !== error) options.onError?.(error)
      throw translated
    }
  }

  const build = (executor: PgDb): Storage => ({
    users: {
      create: (user) =>
        run(async () => {
          const [row] = await executor.insert(jbaUser).values(user).returning()
          return toUser(row!)
        }),

      byId: (id) =>
        run(async () => {
          if (!isUuid(id)) return null
          const [row] = await executor.select().from(jbaUser).where(eq(jbaUser.id, id))
          return row ? toUser(row) : null
        }),

      byEmail: (email) =>
        run(async () => {
          // The column is citext, so equality is case-insensitive.
          const [row] = await executor.select().from(jbaUser).where(eq(jbaUser.email, email))
          return row ? toUser(row) : null
        }),

      update: (id, patch: UserPatch) =>
        run(async () => {
          if (!isUuid(id)) throw new StorageError('not_found', `user ${id} does not exist`)
          const changes = definedOnly(patch)
          const rows = isEmpty(changes)
            ? await executor.select().from(jbaUser).where(eq(jbaUser.id, id))
            : await executor.update(jbaUser).set(changes).where(eq(jbaUser.id, id)).returning()
          if (rows.length === 0) throw new StorageError('not_found', `user ${id} does not exist`)
          return toUser(rows[0]!)
        }),

      delete: (id) =>
        run(async () => {
          if (isUuid(id)) await executor.delete(jbaUser).where(eq(jbaUser.id, id))
        }),
    },

    accounts: {
      create: (account) =>
        run(async () => {
          if (!isUuid(account.userId))
            throw new StorageError('not_found', 'referenced row does not exist')
          const [row] = await executor.insert(jbaAccount).values(account).returning()
          return toAccount(row!)
        }),

      byId: (id) =>
        run(async () => {
          if (!isUuid(id)) return null
          const [row] = await executor.select().from(jbaAccount).where(eq(jbaAccount.id, id))
          return row ? toAccount(row) : null
        }),

      byProvider: (provider, providerAccountId) =>
        run(async () => {
          const [row] = await executor
            .select()
            .from(jbaAccount)
            .where(
              and(
                eq(jbaAccount.provider, provider),
                eq(jbaAccount.providerAccountId, providerAccountId),
              ),
            )
          return row ? toAccount(row) : null
        }),

      listByUser: (userId) =>
        run(async () => {
          if (!isUuid(userId)) return []
          const rows = await executor
            .select()
            .from(jbaAccount)
            .where(eq(jbaAccount.userId, userId))
            .orderBy(asc(jbaAccount.createdAt), asc(jbaAccount.id))
          return rows.map(toAccount)
        }),

      listStaleKeys: (activeKeyVersion, limit) =>
        run(async () => {
          const rows = await executor
            .select()
            .from(jbaAccount)
            .where(ne(jbaAccount.encKeyVersion, activeKeyVersion))
            .orderBy(asc(jbaAccount.createdAt), asc(jbaAccount.id))
            .limit(limit)
          return rows.map(toAccount)
        }),

      update: (id, patch: AccountPatch) =>
        run(async () => {
          if (!isUuid(id)) throw new StorageError('not_found', `account ${id} does not exist`)
          const changes = definedOnly(patch)
          const rows = isEmpty(changes)
            ? await executor.select().from(jbaAccount).where(eq(jbaAccount.id, id))
            : await executor
                .update(jbaAccount)
                .set(changes)
                .where(eq(jbaAccount.id, id))
                .returning()
          if (rows.length === 0) throw new StorageError('not_found', `account ${id} does not exist`)
          return toAccount(rows[0]!)
        }),

      delete: (id) =>
        run(async () => {
          if (isUuid(id)) await executor.delete(jbaAccount).where(eq(jbaAccount.id, id))
        }),
    },

    sessions: {
      create: (session) =>
        run(async () => {
          if (!isUuid(session.userId))
            throw new StorageError('not_found', 'referenced row does not exist')
          const [row] = await executor.insert(jbaSession).values(session).returning()
          return toSession(row!)
        }),

      byTokenHash: (tokenHash) =>
        run(async () => {
          const [row] = await executor
            .select()
            .from(jbaSession)
            .where(eq(jbaSession.tokenHash, tokenHash))
          return row ? toSession(row) : null
        }),

      listByUser: (userId) =>
        run(async () => {
          if (!isUuid(userId)) return []
          const rows = await executor
            .select()
            .from(jbaSession)
            .where(eq(jbaSession.userId, userId))
            .orderBy(desc(jbaSession.createdAt), desc(jbaSession.id))
          return rows.map(toSession)
        }),

      update: (id, patch: SessionPatch) =>
        run(async () => {
          if (!isUuid(id)) throw new StorageError('not_found', `session ${id} does not exist`)
          const changes = definedOnly(patch)
          const rows = isEmpty(changes)
            ? await executor.select().from(jbaSession).where(eq(jbaSession.id, id))
            : await executor
                .update(jbaSession)
                .set(changes)
                .where(eq(jbaSession.id, id))
                .returning()
          if (rows.length === 0) throw new StorageError('not_found', `session ${id} does not exist`)
          return toSession(rows[0]!)
        }),

      delete: (id) =>
        run(async () => {
          if (isUuid(id)) await executor.delete(jbaSession).where(eq(jbaSession.id, id))
        }),

      deleteByUser: (userId, deleteOptions) =>
        run(async () => {
          if (!isUuid(userId)) return 0
          const except = deleteOptions?.except
          const rows = await executor
            .delete(jbaSession)
            .where(
              and(
                eq(jbaSession.userId, userId),
                except && isUuid(except) ? ne(jbaSession.id, except) : undefined,
              ),
            )
            .returning({ id: jbaSession.id })
          return rows.length
        }),

      deleteExpired: (now) =>
        run(async () => {
          const expired = or(lte(jbaSession.expiresAt, now), lte(jbaSession.absoluteExpiresAt, now))
          return deleteInBatches(async () => {
            const batch = executor
              .select({ id: jbaSession.id })
              .from(jbaSession)
              .where(expired)
              .limit(CLEANUP_BATCH)
            const rows = await executor
              .delete(jbaSession)
              .where(inArray(jbaSession.id, batch))
              .returning({ id: jbaSession.id })
            return rows.length
          })
        }),
    },

    verifications: {
      create: (verification) =>
        run(async () => {
          if (!isUuid(verification.userId))
            throw new StorageError('not_found', 'referenced row does not exist')
          const [row] = await executor.insert(jbaVerification).values(verification).returning()
          return toVerification(row!)
        }),

      // One statement: concurrent callers race inside Postgres and exactly one gets the row.
      consumeByTokenHash: (tokenHash, type, now) =>
        run(async () => {
          const [row] = await executor
            .update(jbaVerification)
            .set({ consumedAt: now })
            .where(
              and(
                eq(jbaVerification.tokenHash, tokenHash),
                eq(jbaVerification.type, type),
                isNull(jbaVerification.consumedAt),
                gt(jbaVerification.expiresAt, now),
              ),
            )
            .returning()
          return row ? toVerification(row) : null
        }),

      deleteByUser: (userId, type) =>
        run(async () => {
          if (!isUuid(userId)) return 0
          const rows = await executor
            .delete(jbaVerification)
            .where(
              and(
                eq(jbaVerification.userId, userId),
                type ? eq(jbaVerification.type, type) : undefined,
              ),
            )
            .returning({ id: jbaVerification.id })
          return rows.length
        }),

      deleteExpired: (now) =>
        run(async () => {
          const done = or(lte(jbaVerification.expiresAt, now), isNotNull(jbaVerification.consumedAt))
          return deleteInBatches(async () => {
            const batch = executor
              .select({ id: jbaVerification.id })
              .from(jbaVerification)
              .where(done)
              .limit(CLEANUP_BATCH)
            const rows = await executor
              .delete(jbaVerification)
              .where(inArray(jbaVerification.id, batch))
              .returning({ id: jbaVerification.id })
            return rows.length
          })
        }),
    },

    twoFactor: {
      get: (userId) =>
        run(async () => {
          if (!isUuid(userId)) return null
          const [row] = await executor
            .select()
            .from(jbaTwoFactor)
            .where(eq(jbaTwoFactor.userId, userId))
          return row ?? null
        }),

      upsert: (row: TwoFactor) =>
        run(async () => {
          if (!isUuid(row.userId))
            throw new StorageError('not_found', 'referenced row does not exist')
          const [saved] = await executor
            .insert(jbaTwoFactor)
            .values(row)
            .onConflictDoUpdate({
              target: jbaTwoFactor.userId,
              set: {
                secretEnc: row.secretEnc,
                encKeyVersion: row.encKeyVersion,
                confirmedAt: row.confirmedAt,
                lastUsedStep: row.lastUsedStep,
                createdAt: row.createdAt,
              },
            })
            .returning()
          return saved!
        }),

      // One statement: concurrent attempts with the same code race inside Postgres, one wins.
      markStep: (userId, step) =>
        run(async () => {
          if (!isUuid(userId)) return false
          const rows = await executor
            .update(jbaTwoFactor)
            .set({ lastUsedStep: step })
            .where(
              and(
                eq(jbaTwoFactor.userId, userId),
                or(isNull(jbaTwoFactor.lastUsedStep), lt(jbaTwoFactor.lastUsedStep, step)),
              ),
            )
            .returning({ userId: jbaTwoFactor.userId })
          return rows.length === 1
        }),

      delete: (userId) =>
        run(async () => {
          if (isUuid(userId))
            await executor.delete(jbaTwoFactor).where(eq(jbaTwoFactor.userId, userId))
        }),
    },

    backupCodes: {
      replaceAll: (userId, hashes) =>
        run(async () => {
          if (!isUuid(userId)) throw new StorageError('not_found', 'referenced row does not exist')
          await executor.transaction(async (tx) => {
            // Lock the user row: two replacements at once would otherwise each delete the old set,
            // insert their own and commit, leaving the union of both valid. It also makes an
            // unknown user `not_found` even for an empty set.
            const locked = await tx
              .select({ id: jbaUser.id })
              .from(jbaUser)
              .where(eq(jbaUser.id, userId))
              .for('update')
            if (locked.length === 0)
              throw new StorageError('not_found', 'referenced row does not exist')
            await tx.delete(jbaBackupCode).where(eq(jbaBackupCode.userId, userId))
            if (hashes.length === 0) return
            await tx
              .insert(jbaBackupCode)
              .values(
                hashes.map((codeHash) => ({
                  id: crypto.randomUUID(),
                  userId,
                  codeHash,
                  usedAt: null,
                })),
              )
              .onConflictDoNothing()
          })
        }),

      // One conditional update: the same code used twice at once has exactly one winner.
      consume: (userId, hash, now) =>
        run(async () => {
          if (!isUuid(userId)) return false
          const rows = await executor
            .update(jbaBackupCode)
            .set({ usedAt: now })
            .where(
              and(
                eq(jbaBackupCode.userId, userId),
                eq(jbaBackupCode.codeHash, hash),
                isNull(jbaBackupCode.usedAt),
              ),
            )
            .returning({ id: jbaBackupCode.id })
          return rows.length === 1
        }),

      countRemaining: (userId) =>
        run(async () => {
          if (!isUuid(userId)) return 0
          const [row] = await executor
            .select({ remaining: count() })
            .from(jbaBackupCode)
            .where(and(eq(jbaBackupCode.userId, userId), isNull(jbaBackupCode.usedAt)))
          return Number(row?.remaining ?? 0)
        }),
    },

    // Errors thrown by the callback itself must reach the caller untouched (a mail or HTTP failure
    // with code ECONNREFUSED is not a storage outage). The callback's error is remembered, and only
    // errors that did NOT come from it (begin, commit, a dead connection) are translated.
    transaction: async (fn) => {
      let fromCallback: { error: unknown } | undefined
      try {
        return await executor.transaction(async (tx) => {
          try {
            return await fn(build(tx as PgDb))
          } catch (error) {
            fromCallback = { error }
            throw error
          }
        })
      } catch (error) {
        if (fromCallback && fromCallback.error === error) throw error
        const translated = translate(error)
        if (translated !== error) options.onError?.(error)
        throw translated
      }
    },
  })

  return build(db)
}
