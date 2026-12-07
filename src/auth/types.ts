import type { Clock } from '../core/clock'
import type { ResolvedConfig } from '../core/config'
import type { IpHeaderConfig } from '../core/http'
import type { Logger, LogSink } from '../core/log'
import type { RateLimiter, RateRuleName } from '../core/rate-limit'
import type { Kv } from '../kv/types'
import type { JwksSource } from '../oauth/jwks'
import type { BreachResult } from '../password/breached'
import type { PasswordHasher, PasswordVerifier } from '../password/hasher'
import type { PasswordPolicy } from '../password/policy'
import type { OpenApiFragment } from './openapi'
import type { Vault } from './vault'
import type { Sealer } from '../vault/seal'
import type { SessionManager } from '../session/manager'
import type { ExternalIdentity, OAuthProvider } from '../oauth/provider'
import type { Account, Session, Storage, User } from '../storage/types'

/** A linked account as the outside world sees it: never a token, encrypted or not. */
export interface PublicAccount {
  id: string
  provider: string
  providerAccountId: string
  email: string | null
  label: string
  isLoginIdentity: boolean
  scopes: string[]
  status: Account['status']
  createdAt: Date
  lastRefreshedAt: Date | null
}

/** The user as the outside world sees it: no password hash. */
export interface PublicUser {
  id: string
  email: string
  emailVerified: boolean
  name: string | null
  image: string | null
  twoFactorEnabled: boolean
  /** False for a user who signed up through a provider: confirm with a code or a provider instead. */
  hasPassword: boolean
  createdAt: Date
}

/** A session as the outside world sees it: no token hash. */
export interface PublicSession {
  id: string
  createdAt: Date
  expiresAt: Date
  absoluteExpiresAt: Date
  ip: string | null
  userAgent: string | null
  amr: string[]
  mfaVerified: boolean
}

export interface EmailMessage {
  type: 'verify_email' | 'reset_password' | 'password_changed' | 'signup_existing_account'
  to: string
  user: { id: string; name?: string }
  /** Present for `verify_email` and `reset_password`. Contains a secret: never log it. */
  url?: string
  expiresAt?: Date
}

/** Hooks run after the state change. A throwing hook is logged and never fails the request. */
export interface AuthHooks {
  'user.created'?: (event: { user: PublicUser }) => void | Promise<void>
  'session.created'?: (event: {
    user: PublicUser
    session: PublicSession
    method: 'password' | 'oauth' | 'mfa'
  }) => void | Promise<void>
  'account.linked'?: (event: {
    user: PublicUser
    account: PublicAccount
    intent: 'login' | 'link'
  }) => void | Promise<void>
  /** Runs BEFORE a sign-in or link completes. Throw to refuse (invite-only apps, domain checks). */
  'authorize.signIn'?: (event: {
    identity: Omit<ExternalIdentity, 'profile'>
    provider: string
    intent: 'login' | 'link'
  }) => void | Promise<void>
  /** A provider rejected the stored refresh token: the user must connect the account again. */
  'account.needsReauth'?: (event: {
    userId: string
    accountId: string
    provider: string
  }) => void | Promise<void>
  'account.unlinked'?: (event: {
    userId: string
    accountId: string
    provider: string
  }) => void | Promise<void>
  'twoFactor.enabled'?: (event: { userId: string }) => void | Promise<void>
  'twoFactor.disabled'?: (event: { userId: string }) => void | Promise<void>
  'password.changed'?: (event: { userId: string }) => void | Promise<void>
  'session.revoked'?: (event: {
    userId: string
    sessionId: string
    /** `session_limit`: ended by `session.maxPerUser` when the user signed in elsewhere. */
    reason: 'sign_out' | 'sign_in' | 'revoked' | 'revoke_others' | 'session_limit'
  }) => void | Promise<void>
}

export interface EmailPasswordOptions {
  enabled?: boolean
  requireEmailVerification?: boolean
  minPasswordLength?: number
  maxPasswordLength?: number
  breachedPasswordCheck?: 'hibp' | false
  verificationTtlSeconds?: number
  resetTtlSeconds?: number
  /** Default: argon2id through `@node-rs/argon2`, loaded on first use. */
  hasher?: PasswordHasher
}

export interface AuthOptions {
  baseUrl: string
  basePath?: string
  trustedOrigins?: string[]
  ipHeader?: IpHeaderConfig
  acknowledgeSingleInstance?: boolean
  pages?: { verifyEmail?: string; resetPassword?: string; error?: string; twoFactor?: string }
  twoFactor?: {
    issuer?: string
    applyToOAuthSignIn?: boolean
    /** Time to answer the second step, 60 to 1800. Default 300. */
    challengeTtlSeconds?: number
    /** `false`: no new enrolment; enrolled users keep verifying and can turn it off. Default true. */
    enabled?: boolean
    /** Backup codes per enrolment or regeneration, 5 to 20. Default 10. */
    backupCodeCount?: number
  }
  /** `enabled: false`: invite-only. No password sign-up, no new user from a provider sign-in. */
  signUp?: { enabled?: boolean }
  /** `enabled: false`: providers only sign in; `intent=link` and native linking answer 404. */
  accountLinking?: { enabled?: boolean }
  /**
   * Native (mobile, desktop) apps. Off by default. `enabled`: accept the session token as
   * `Authorization: Bearer`; such a request never uses a cookie and skips the origin check.
   * `redirects`: the exact addresses (`com.example.app:/auth`, an https app link) a provider
   * sign-in started by the app may return to.
   */
  native?: {
    enabled?: boolean
    redirects?: string[]
    /** Life of the one-time hand-off code, 10 to 300. Default 60. */
    codeTtlSeconds?: number
    /** Life of a link start URL, 30 to 600. Default 120. */
    linkTicketTtlSeconds?: number
  }
  /** Calls to providers. `timeoutMs`: 1000 to 60000, default 10000. */
  http?: { timeoutMs?: number }
  /** `flowTtlSeconds`: time to finish a provider sign-in or link, 60 to 3600. Default 600. */
  oauth?: { flowTtlSeconds?: number }
  /**
   * Changes to the built-in rate limits, keyed by rule name: `{ limit, windowSeconds }` (either may
   * be left out) or `false` to turn a rule off. Unknown names are refused at startup.
   */
  rateLimits?: Partial<
    Record<RateRuleName, { limit?: number; windowSeconds?: number } | false>
  >
  storage: Storage
  kv: Kv
  /** OAuth providers, from the factories in `justbetterauth/providers`. Ids must be unique. */
  providers?: OAuthProvider[]
  /** Used for the breached-password check. Default: global `fetch`. */
  fetch?: typeof fetch
  /**
   * How provider tokens and two-step secrets are encrypted at rest: versioned AES-256-GCM `keys`, or
   * your own `sealer` (a KMS). A sealer must bind each ciphertext to the `rowId` and `column` it is
   * given (as AEAD associated data), or a database writer can swap ciphertexts between rows.
   */
  vault: (
    | { keys: Record<string, string>; activeKeyVersion: number; sealer?: never }
    | { sealer: Sealer; keys?: never; activeKeyVersion?: never }
  ) & {
    /** Life of a token-refresh lock whose holder died, 5000 to 300000. Default 30000; above `http.timeoutMs`. */
    lockTtlMs?: number
    /** How long to wait for another process's refresh. Default 35000; above `lockTtlMs`. */
    waitMs?: number
  }
  emailPassword?: EmailPasswordOptions
  session?: {
    /** Sign-out after this long without a request (sliding). Default 7 days. */
    idleTtlSeconds?: number
    /** Hard cap on a session's life, whatever its activity. Default 30 days. */
    absoluteTtlSeconds?: number
    /** How long after signing in a session counts as a recent sign-in. Default 600 (10 minutes). */
    freshSeconds?: number
    /** `__Host-` is added on https (`__Secure-` with `cookieDomain`). Default `jba_session`. */
    cookieName?: string
    /** Default `lax`. `strict` withholds the cookie on any arrival from another site. */
    sameSite?: 'lax' | 'strict'
    /** Share the session with subdomains: `example.com`. Must cover the host of `baseUrl`. */
    cookieDomain?: string
    /** Most live sessions per user; a new sign-in ends the least recently used. Default: no cap. */
    maxPerUser?: number
  }
  /** Delivery is best effort: the library never waits for it on the response path. */
  sendEmail?: (message: EmailMessage) => Promise<void>
  hooks?: AuthHooks
  /** Receives redacted log lines. Default: console (silent when NODE_ENV=test). */
  logger?: LogSink
  /** For tests. */
  clock?: Clock
}

export interface SessionState {
  user: User
  session: Session
}

/** Everything a route handler may use. Built once by `createAuth`. */
export interface Deps {
  config: ResolvedConfig
  storage: Storage
  kv: Kv
  clock: Clock
  logger: Logger
  sessions: SessionManager
  limiter: RateLimiter
  hasher: PasswordHasher
  verifier: PasswordVerifier
  policy: PasswordPolicy
  /** Configured OAuth providers by id. */
  providers: ReadonlyMap<string, OAuthProvider>
  /** The `fetch` used for every provider call (token, JWKS, userinfo). */
  http: typeof fetch
  jwks: JwksSource
  hooks: AuthHooks
  checkBreached: (password: string) => Promise<BreachResult>
  sendEmail: (message: EmailMessage) => void
  runHook: <K extends keyof AuthHooks>(
    name: K,
    event: Parameters<NonNullable<AuthHooks[K]>>[0],
  ) => Promise<void>
}

export interface RouteContext {
  request: Request
  url: URL
  params: Record<string, string>
  /** Raw client address (may be `unknown`); use `normalizeIp` before storing it. */
  ip: string
  userAgent: string | null
  deps: Deps
  /** Set for routes with `auth` other than `none`; also set (when there is one) for `none`. */
  state: SessionState | null
  readBody(): Promise<unknown>
}

export interface Auth {
  /** Provider tokens: `getAccessToken`, `withAccessToken`, `seal`, `open`, `reencryptAll`. */
  vault: Vault
  /** Mount at `basePath/*`. `ip` is the socket address of the caller. */
  handler(request: Request, context?: { ip?: string }): Promise<Response>
  /** OpenAPI 3.1 paths and components of the enabled routes, to merge into the app's document. */
  openapi(): OpenApiFragment
  api: {
    getSession(
      headers: Headers,
      options?: { allowPendingMfa?: boolean },
    ): Promise<{ user: PublicUser; session: PublicSession } | null>
    /** Throws REAUTH_REQUIRED when the session was created more than `freshSeconds` ago. */
    requireFresh(session: Pick<PublicSession, 'createdAt'>): void
    listAccounts(userId: string): Promise<PublicAccount[]>
    updateAccount(
      userId: string,
      accountId: string,
      patch: { label?: string; isLoginIdentity?: boolean },
    ): Promise<PublicAccount>
    /** Revokes at the provider (best effort), then deletes. Refused for the last way to sign in. */
    unlinkAccount(userId: string, accountId: string): Promise<void>
    /** Newest first. */
    listSessions(userId: string): Promise<PublicSession[]>
    /** Throws NOT_FOUND when the session does not belong to the user. */
    revokeSession(userId: string, sessionId: string): Promise<void>
    revokeAllSessions(userId: string, options?: { except?: string }): Promise<void>
    /**
     * A user made by the app (a seed, a script): the sign-up's password policy, breach check and
     * hash, no mail, the `user.created` hook awaited (its failure is logged, not thrown). Null when
     * the address is taken. `emailVerified: true` skips the proof that someone owns the address:
     * trusted server code only, never with an address taken from a request.
     */
    createUser(input: {
      email: string
      password: string
      name?: string
      emailVerified?: boolean
    }): Promise<PublicUser | null>
    /** Cascades to the user's sessions and pending links. Deleting a missing user is a no-op. */
    deleteUser(userId: string): Promise<void>
    /** Deletes expired sessions and expired or used links. Call it from a scheduled task. */
    cleanup(now?: Date): Promise<{ sessions: number; verifications: number }>
  }
}
