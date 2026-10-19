import { uuidv7 } from '../crypto/random'
import type { Account, Session, TwoFactor, User, Verification } from '../storage/types'

export const T0 = new Date('2026-03-01T12:00:00.000Z')

const minutes = (n: number) => new Date(T0.getTime() + n * 60_000)
const bytes = (...values: number[]) => new Uint8Array(values)

let counter = 0
/** Unique 32-byte hash-like value so unique indexes never collide by accident. */
export function uniqueHash(): Uint8Array {
  counter++
  const out = new Uint8Array(32)
  new DataView(out.buffer).setUint32(0, counter)
  return out
}

export function makeUser(overrides: Partial<User> = {}): User {
  const id = overrides.id ?? uuidv7()
  return {
    id,
    email: `${id}@example.com`,
    emailVerifiedAt: null,
    name: null,
    image: null,
    passwordHash: null,
    twoFactorEnabled: false,
    createdAt: T0,
    updatedAt: T0,
    ...overrides,
  }
}

export function makeAccount(userId: string, overrides: Partial<Account> = {}): Account {
  const id = overrides.id ?? uuidv7()
  return {
    id,
    userId,
    provider: 'google',
    providerAccountId: `acct-${id}`,
    email: null,
    emailTrusted: false,
    label: 'Account',
    isLoginIdentity: false,
    scopes: ['openid', 'email'],
    accessTokenEnc: bytes(1, 2, 3),
    refreshTokenEnc: bytes(4, 5, 6),
    encKeyVersion: 1,
    expiresAt: minutes(60),
    status: 'active',
    profile: {},
    createdAt: T0,
    updatedAt: T0,
    lastRefreshedAt: null,
    ...overrides,
  }
}

export function makeSession(userId: string, overrides: Partial<Session> = {}): Session {
  return {
    id: uuidv7(),
    userId,
    tokenHash: uniqueHash(),
    expiresAt: minutes(60),
    absoluteExpiresAt: minutes(600),
    createdAt: T0,
    lastSeenAt: T0,
    ip: null,
    userAgent: null,
    mfaVerifiedAt: null,
    amr: ['pwd'],
    ...overrides,
  }
}

export function makeVerification(
  userId: string,
  overrides: Partial<Verification> = {},
): Verification {
  return {
    id: uuidv7(),
    userId,
    type: 'verify_email',
    tokenHash: uniqueHash(),
    expiresAt: minutes(60),
    consumedAt: null,
    createdAt: T0,
    ...overrides,
  }
}

export { minutes }

export function makeTwoFactor(userId: string, overrides: Partial<TwoFactor> = {}): TwoFactor {
  return {
    userId,
    secretEnc: bytes(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20),
    encKeyVersion: 1,
    confirmedAt: null,
    lastUsedStep: null,
    createdAt: T0,
    ...overrides,
  }
}
