// Durable entities and the storage interface. Dates and Uint8Array cross this
// boundary as real Date / Uint8Array values; adapters map them to their column types.

export interface User {
  id: string
  /** Normalized with `normalizeEmail` before it reaches storage. */
  email: string
  emailVerifiedAt: Date | null
  name: string | null
  image: string | null
  /** argon2id PHC string; null means the user has no password. */
  passwordHash: string | null
  twoFactorEnabled: boolean
  createdAt: Date
  updatedAt: Date
}

export type AccountStatus = 'active' | 'needs_reauth' | 'revoked'

/** A linked third-party account and its encrypted tokens. */
export interface Account {
  /** Generated in application code before insert: it is the AAD of the encrypted columns. */
  id: string
  userId: string
  provider: string
  providerAccountId: string
  email: string | null
  emailTrusted: boolean
  label: string
  isLoginIdentity: boolean
  scopes: string[]
  accessTokenEnc: Uint8Array
  refreshTokenEnc: Uint8Array | null
  encKeyVersion: number
  expiresAt: Date | null
  status: AccountStatus
  /** Non-sensitive profile subset (avatar, handle). */
  profile: Record<string, unknown>
  createdAt: Date
  updatedAt: Date
  lastRefreshedAt: Date | null
}

export interface Session {
  id: string
  userId: string
  /** SHA-256 of the cookie token. The raw token is never stored. */
  tokenHash: Uint8Array
  /** Idle expiry; slides on use. */
  expiresAt: Date
  /** Hard cap; never extended. */
  absoluteExpiresAt: Date
  createdAt: Date
  lastSeenAt: Date
  ip: string | null
  userAgent: string | null
  mfaVerifiedAt: Date | null
  /** Authentication methods used: `pwd`, `oauth:google`, `totp`... */
  amr: string[]
}

export type VerificationType = 'verify_email' | 'reset_password'

export interface Verification {
  id: string
  userId: string
  type: VerificationType
  /** SHA-256 of the emailed token. */
  tokenHash: Uint8Array
  expiresAt: Date
  consumedAt: Date | null
  createdAt: Date
}

export type UserPatch = Partial<Omit<User, 'id' | 'createdAt'>>
export type AccountPatch = Partial<
  Omit<Account, 'id' | 'userId' | 'provider' | 'providerAccountId' | 'createdAt'>
>
export type SessionPatch = Partial<Omit<Session, 'id' | 'userId' | 'tokenHash' | 'createdAt'>>

/**
 * Failure modes adapters translate their driver errors into:
 * - `conflict`: a uniqueness rule was violated (duplicate email, second login identity...)
 * - `not_found`: a row to update, or a referenced user, does not exist
 * - `invalid`: the database rejected a value (a NUL character in text, a malformed address, a
 *   number that does not fit its column). The caller sent bad data; it is not an outage.
 * - `unavailable`: the backing store failed
 */
export class StorageError extends Error {
  readonly code: 'conflict' | 'not_found' | 'invalid' | 'unavailable'

  constructor(code: StorageError['code'], message: string) {
    super(message)
    this.name = 'StorageError'
    this.code = code
  }
}

export interface UserStore {
  create(user: User): Promise<User>
  byId(id: string): Promise<User | null>
  byEmail(email: string): Promise<User | null>
  update(id: string, patch: UserPatch): Promise<User>
  /** Cascades to the user's accounts, sessions and verifications. Missing id is a no-op. */
  delete(id: string): Promise<void>
}

export interface AccountStore {
  /** Conflicts: same (provider, providerAccountId); a second login identity for (user, provider). */
  create(account: Account): Promise<Account>
  byId(id: string): Promise<Account | null>
  byProvider(provider: string, providerAccountId: string): Promise<Account | null>
  /** Oldest first. */
  listByUser(userId: string): Promise<Account[]>
  update(id: string, patch: AccountPatch): Promise<Account>
  delete(id: string): Promise<void>
  /** Accounts whose tokens are not sealed with `activeKeyVersion`, oldest first (key rotation). */
  listStaleKeys(activeKeyVersion: number, limit: number): Promise<Account[]>
}

/** A user's TOTP enrollment. Inactive until `confirmedAt` is set. */
export interface TwoFactor {
  userId: string
  /** The TOTP secret, sealed with the vault (AAD `${userId}:totp`). */
  secretEnc: Uint8Array
  encKeyVersion: number
  confirmedAt: Date | null
  /** The last time step that was accepted: a code for that step or an earlier one is refused. */
  lastUsedStep: number | null
  createdAt: Date
}

export interface TwoFactorStore {
  get(userId: string): Promise<TwoFactor | null>
  /** Creates or replaces the user's enrollment. `not_found` when the user does not exist. */
  upsert(row: TwoFactor): Promise<TwoFactor>
  /**
   * Compare-and-set: records `step` as used and returns true only when it is newer than the last
   * accepted one (or none was accepted). Concurrent attempts with the same code: exactly one wins.
   */
  markStep(userId: string, step: number): Promise<boolean>
  delete(userId: string): Promise<void>
}

export interface BackupCodeStore {
  /** Replaces all of the user's backup codes (used or not) with these hashes, atomically. */
  replaceAll(userId: string, hashes: Uint8Array[]): Promise<void>
  /** Marks an unused code as used and returns true; false for unknown or used codes. One winner under concurrency. */
  consume(userId: string, hash: Uint8Array, now: Date): Promise<boolean>
  countRemaining(userId: string): Promise<number>
}

export interface SessionStore {
  create(session: Session): Promise<Session>
  byTokenHash(tokenHash: Uint8Array): Promise<Session | null>
  /** Newest first. */
  listByUser(userId: string): Promise<Session[]>
  update(id: string, patch: SessionPatch): Promise<Session>
  delete(id: string): Promise<void>
  deleteByUser(userId: string, options?: { except?: string }): Promise<number>
  /** Deletes sessions whose idle or absolute expiry is at or before `now`. */
  deleteExpired(now: Date): Promise<number>
}

export interface VerificationStore {
  create(verification: Verification): Promise<Verification>
  /**
   * Atomically marks the matching, unconsumed, unexpired verification as consumed and
   * returns it. Concurrent callers get it at most once; everyone else gets null.
   */
  consumeByTokenHash(
    tokenHash: Uint8Array,
    type: VerificationType,
    now: Date,
  ): Promise<Verification | null>
  deleteByUser(userId: string, type?: VerificationType): Promise<number>
  /** Deletes verifications that are expired (at or before `now`) or already consumed. */
  deleteExpired(now: Date): Promise<number>
}

export interface Storage {
  /** True for stores that lose their data on restart (the in-memory one). */
  readonly volatile?: boolean
  users: UserStore
  accounts: AccountStore
  sessions: SessionStore
  verifications: VerificationStore
  twoFactor: TwoFactorStore
  backupCodes: BackupCodeStore
  /** All-or-nothing. Nested calls join the outer transaction. */
  transaction<T>(fn: (tx: Storage) => Promise<T>): Promise<T>
}
