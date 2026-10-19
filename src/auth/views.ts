import type { Account, Session, User } from '../storage/types'
import type { PublicAccount, PublicSession, PublicUser } from './types'

export function toPublicUser(user: User): PublicUser {
  return {
    id: user.id,
    email: user.email,
    emailVerified: user.emailVerifiedAt !== null,
    name: user.name,
    image: user.image,
    twoFactorEnabled: user.twoFactorEnabled,
    hasPassword: user.passwordHash !== null,
    createdAt: user.createdAt,
  }
}

export function toPublicSession(session: Session): PublicSession {
  return {
    id: session.id,
    createdAt: session.createdAt,
    expiresAt: session.expiresAt,
    absoluteExpiresAt: session.absoluteExpiresAt,
    ip: session.ip,
    userAgent: session.userAgent,
    amr: session.amr,
    mfaVerified: session.mfaVerifiedAt !== null,
  }
}

export function toPublicAccount(account: Account): PublicAccount {
  return {
    id: account.id,
    provider: account.provider,
    providerAccountId: account.providerAccountId,
    email: account.email,
    label: account.label,
    isLoginIdentity: account.isLoginIdentity,
    scopes: account.scopes,
    status: account.status,
    createdAt: account.createdAt,
    lastRefreshedAt: account.lastRefreshedAt,
  }
}
