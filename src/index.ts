// Public API of `justbetterauth` at this stage. Internals (session manager, rate limiter,
// config resolution...) stay unexported until `createAuth` ties them together.

export {
  AuthError,
  ConfigError,
  errorResponse,
  isAuthError,
  toAuthError,
  type AuthErrorCode,
} from './core/errors'
export { systemClock, type Clock } from './core/clock'
export { normalizeEmail } from './core/email'
export { RATE_RULE_NAMES, type RateRuleName } from './core/rate-limit'
export {
  createSealer,
  type OpenInput,
  type SealInput,
  type Sealer,
  type VaultConfig,
} from './vault/seal'
export type { Kv } from './kv/types'
export {
  StorageError,
  type Account,
  type AccountPatch,
  type AccountStatus,
  type AccountStore,
  type Session,
  type SessionPatch,
  type SessionStore,
  type Storage,
  type User,
  type UserPatch,
  type UserStore,
  type Verification,
  type VerificationStore,
  type VerificationType,
} from './storage/types'
export { createArgon2Hasher, type Argon2Options } from './password/hasher'
export { createAuth, defineAuthConfig } from './auth/create-auth'
export type { OpenApiFragment } from './auth/openapi'
export { assertSameOrigin } from './core/csrf'
export { UpstreamUnauthorized } from './auth/vault'
export type {
  Auth,
  AuthHooks,
  AuthOptions,
  EmailMessage,
  EmailPasswordOptions,
  PublicAccount,
  PublicSession,
  PublicUser,
} from './auth/types'
export type { PasswordHasher } from './password/hasher'
