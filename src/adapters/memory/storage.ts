import { bytesToHex } from '../../crypto/encoding'
import {
  StorageError,
  type Account,
  type Session,
  type Storage,
  type TwoFactor,
  type User,
  type Verification,
} from '../../storage/types'

interface State {
  users: Map<string, User>
  accounts: Map<string, Account>
  sessions: Map<string, Session>
  verifications: Map<string, Verification>
  twoFactor: Map<string, TwoFactor>
  /** key: `${userId}:${hex(hash)}` */
  backupCodes: Map<string, { userId: string; hash: Uint8Array; usedAt: Date | null }>
}

const copy = <T>(value: T): T => structuredClone(value)

/**
 * In-memory Storage for tests and examples. Not for production: data is lost on
 * restart. Reads and writes copy values so callers cannot mutate stored rows, and
 * `transaction` restores a snapshot on failure (it does not isolate concurrent work).
 */
export function createMemoryStorage(): Storage {
  const state: State = {
    users: new Map(),
    accounts: new Map(),
    sessions: new Map(),
    verifications: new Map(),
    twoFactor: new Map(),
    backupCodes: new Map(),
  }

  const requireUser = (userId: string) => {
    if (!state.users.has(userId))
      throw new StorageError('not_found', `user ${userId} does not exist`)
  }

  const loginIdentityTaken = (account: Account, ignoreId?: string): boolean =>
    account.isLoginIdentity &&
    [...state.accounts.values()].some(
      (other) =>
        other.id !== ignoreId &&
        other.userId === account.userId &&
        other.provider === account.provider &&
        other.isLoginIdentity,
    )

  const storage: Storage = {
    volatile: true,
    users: {
      async create(user) {
        const email = user.email.toLowerCase()
        if ([...state.users.values()].some((existing) => existing.email.toLowerCase() === email)) {
          throw new StorageError('conflict', 'email already in use')
        }
        if (state.users.has(user.id)) throw new StorageError('conflict', 'user id already exists')
        state.users.set(user.id, copy(user))
        return copy(user)
      },
      async byId(id) {
        const user = state.users.get(id)
        return user ? copy(user) : null
      },
      async byEmail(email) {
        const wanted = email.toLowerCase()
        const user = [...state.users.values()].find(
          (candidate) => candidate.email.toLowerCase() === wanted,
        )
        return user ? copy(user) : null
      },
      async update(id, patch) {
        const current = state.users.get(id)
        if (!current) throw new StorageError('not_found', `user ${id} does not exist`)
        const next = { ...current, ...copy(patch) }
        if (
          patch.email !== undefined &&
          [...state.users.values()].some(
            (other) => other.id !== id && other.email.toLowerCase() === next.email.toLowerCase(),
          )
        ) {
          throw new StorageError('conflict', 'email already in use')
        }
        state.users.set(id, next)
        return copy(next)
      },
      async delete(id) {
        state.users.delete(id)
        for (const [key, account] of state.accounts)
          if (account.userId === id) state.accounts.delete(key)
        for (const [key, session] of state.sessions)
          if (session.userId === id) state.sessions.delete(key)
        for (const [key, row] of state.verifications)
          if (row.userId === id) state.verifications.delete(key)
        state.twoFactor.delete(id)
        for (const [key, row] of state.backupCodes)
          if (row.userId === id) state.backupCodes.delete(key)
      },
    },

    accounts: {
      async create(account) {
        requireUser(account.userId)
        if (state.accounts.has(account.id))
          throw new StorageError('conflict', 'account id already exists')
        const duplicate = [...state.accounts.values()].some(
          (other) =>
            other.provider === account.provider &&
            other.providerAccountId === account.providerAccountId,
        )
        if (duplicate) throw new StorageError('conflict', 'account already linked')
        if (loginIdentityTaken(account))
          throw new StorageError('conflict', 'login identity already set for provider')
        state.accounts.set(account.id, copy(account))
        return copy(account)
      },
      async byId(id) {
        const account = state.accounts.get(id)
        return account ? copy(account) : null
      },
      async byProvider(provider, providerAccountId) {
        const account = [...state.accounts.values()].find(
          (candidate) =>
            candidate.provider === provider && candidate.providerAccountId === providerAccountId,
        )
        return account ? copy(account) : null
      },
      async listByUser(userId) {
        return [...state.accounts.values()]
          .filter((account) => account.userId === userId)
          .sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime())
          .map(copy)
      },
      async listStaleKeys(activeKeyVersion, limit) {
        return [...state.accounts.values()]
          .filter((account) => account.encKeyVersion !== activeKeyVersion)
          .sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime() || a.id.localeCompare(b.id))
          .slice(0, limit)
          .map(copy)
      },
      async update(id, patch) {
        const current = state.accounts.get(id)
        if (!current) throw new StorageError('not_found', `account ${id} does not exist`)
        const next = { ...current, ...copy(patch) }
        if (loginIdentityTaken(next, id))
          throw new StorageError('conflict', 'login identity already set for provider')
        state.accounts.set(id, next)
        return copy(next)
      },
      async delete(id) {
        state.accounts.delete(id)
      },
    },

    sessions: {
      async create(session) {
        requireUser(session.userId)
        const hash = bytesToHex(session.tokenHash)
        if (state.sessions.has(session.id))
          throw new StorageError('conflict', 'session id already exists')
        if ([...state.sessions.values()].some((other) => bytesToHex(other.tokenHash) === hash)) {
          throw new StorageError('conflict', 'token hash already exists')
        }
        state.sessions.set(session.id, copy(session))
        return copy(session)
      },
      async byTokenHash(tokenHash) {
        const hash = bytesToHex(tokenHash)
        const session = [...state.sessions.values()].find(
          (candidate) => bytesToHex(candidate.tokenHash) === hash,
        )
        return session ? copy(session) : null
      },
      async listByUser(userId) {
        return [...state.sessions.values()]
          .filter((session) => session.userId === userId)
          .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())
          .map(copy)
      },
      async update(id, patch) {
        const current = state.sessions.get(id)
        if (!current) throw new StorageError('not_found', `session ${id} does not exist`)
        const next = { ...current, ...copy(patch) }
        state.sessions.set(id, next)
        return copy(next)
      },
      async delete(id) {
        state.sessions.delete(id)
      },
      async deleteByUser(userId, options) {
        let removed = 0
        for (const [key, session] of state.sessions) {
          if (session.userId === userId && session.id !== options?.except) {
            state.sessions.delete(key)
            removed++
          }
        }
        return removed
      },
      async deleteExpired(now) {
        let removed = 0
        for (const [key, session] of state.sessions) {
          if (
            session.expiresAt.getTime() <= now.getTime() ||
            session.absoluteExpiresAt.getTime() <= now.getTime()
          ) {
            state.sessions.delete(key)
            removed++
          }
        }
        return removed
      },
    },

    verifications: {
      async create(verification) {
        requireUser(verification.userId)
        const hash = bytesToHex(verification.tokenHash)
        if (
          [...state.verifications.values()].some((other) => bytesToHex(other.tokenHash) === hash)
        ) {
          throw new StorageError('conflict', 'token hash already exists')
        }
        state.verifications.set(verification.id, copy(verification))
        return copy(verification)
      },
      async consumeByTokenHash(tokenHash, type, now) {
        // No await between the read and the write: the check-and-set is atomic on one thread.
        const hash = bytesToHex(tokenHash)
        const row = [...state.verifications.values()].find(
          (candidate) => bytesToHex(candidate.tokenHash) === hash && candidate.type === type,
        )
        if (!row || row.consumedAt !== null || row.expiresAt.getTime() <= now.getTime()) return null
        row.consumedAt = new Date(now)
        return copy(row)
      },
      async deleteByUser(userId, type) {
        let removed = 0
        for (const [key, row] of state.verifications) {
          if (row.userId === userId && (type === undefined || row.type === type)) {
            state.verifications.delete(key)
            removed++
          }
        }
        return removed
      },
      async deleteExpired(now) {
        let removed = 0
        for (const [key, row] of state.verifications) {
          if (row.consumedAt !== null || row.expiresAt.getTime() <= now.getTime()) {
            state.verifications.delete(key)
            removed++
          }
        }
        return removed
      },
    },

    twoFactor: {
      async get(userId) {
        const row = state.twoFactor.get(userId)
        return row ? copy(row) : null
      },
      async upsert(row) {
        requireUser(row.userId)
        state.twoFactor.set(row.userId, copy(row))
        return copy(row)
      },
      async markStep(userId, step) {
        const row = state.twoFactor.get(userId)
        if (!row || (row.lastUsedStep !== null && row.lastUsedStep >= step)) return false
        row.lastUsedStep = step
        return true
      },
      async delete(userId) {
        state.twoFactor.delete(userId)
      },
    },

    backupCodes: {
      async replaceAll(userId, hashes) {
        requireUser(userId)
        for (const [key, row] of state.backupCodes)
          if (row.userId === userId) state.backupCodes.delete(key)
        for (const hash of hashes) {
          state.backupCodes.set(`${userId}:${bytesToHex(hash)}`, {
            userId,
            hash: copy(hash),
            usedAt: null,
          })
        }
      },
      async consume(userId, hash, now) {
        const row = state.backupCodes.get(`${userId}:${bytesToHex(hash)}`)
        if (!row || row.usedAt !== null) return false
        row.usedAt = new Date(now)
        return true
      },
      async countRemaining(userId) {
        return [...state.backupCodes.values()].filter(
          (row) => row.userId === userId && row.usedAt === null,
        ).length
      },
    },

    async transaction(fn) {
      const snapshot = structuredClone(state)
      try {
        return await fn(storage)
      } catch (error) {
        for (const key of Object.keys(state) as (keyof State)[]) {
          const target = state[key] as Map<string, unknown>
          target.clear()
          for (const [id, value] of snapshot[key] as Map<string, unknown>) target.set(id, value)
        }
        throw error
      }
    },
  }

  return storage
}
