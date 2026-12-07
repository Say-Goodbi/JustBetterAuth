import { z } from 'zod'
import { createSealer, type Sealer } from '../vault/seal'
import { RATE_RULE_NAMES, type RateOverrides } from './rate-limit'
import { ConfigError } from './errors'

// An origin is scheme + host + optional port: no path, no trailing slash.
const origin = z.string().refine(
  (value) => {
    try {
      return new URL(value).origin === value
    } catch {
      return false
    }
  },
  { message: 'must be an origin such as https://example.com (no path, no trailing slash)' },
)

// Where a native sign-in returns: an app's own scheme, an https app link, or a loopback address
// (desktop apps, RFC 8252). Never a scheme a browser would run, and no query or fragment.
const UNSAFE_SCHEMES = new Set(['javascript:', 'data:', 'vbscript:', 'file:', 'blob:', 'about:'])
const appRedirect = z.string().refine(
  (value) => {
    if (!URL.canParse(value)) return false
    const url = new URL(value)
    if (UNSAFE_SCHEMES.has(url.protocol) || url.search || url.hash || value.includes('#')) {
      return false
    }
    if (url.protocol === 'http:') return ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname)
    return true
  },
  { message: 'must be an app scheme, an https link or a loopback http address, with no query' },
)

const optionsSchema = z
  .object({
    baseUrl: origin,
    basePath: z
      .string()
      .regex(/^\/[A-Za-z0-9/_-]*[A-Za-z0-9_-]$/, 'must start with / and must not end with /')
      .default('/api/auth'),
    trustedOrigins: z.array(origin).default([]),
    /** Opt in to a forwarded-for header; without it only the socket address is used. */
    ipHeader: z
      .object({
        name: z
          .string()
          .regex(/^[A-Za-z0-9-]+$/)
          .transform((name) => name.toLowerCase()),
        trustedProxies: z.number().int().min(1).max(10),
      })
      .optional(),
    /** Required to run the in-memory storage or Kv with NODE_ENV=production. */
    acknowledgeSingleInstance: z.boolean().default(false),
    /** Pages of the app that the emailed links open (relative to baseUrl). */
    pages: z
      .object({
        verifyEmail: z
          .string()
          .regex(/^\/(?!\/)[A-Za-z0-9/_-]*$/, 'must be a path such as /verify-email')
          .default('/verify-email'),
        twoFactor: z
          .string()
          .regex(/^\/(?!\/)[A-Za-z0-9/_-]*$/, 'must be a path such as /two-factor')
          .default('/two-factor'),
        error: z
          .string()
          .regex(/^\/(?!\/)[A-Za-z0-9/_-]*$/, 'must be a path such as /auth-error')
          .default('/auth-error'),
        resetPassword: z
          .string()
          .regex(/^\/(?!\/)[A-Za-z0-9/_-]*$/, 'must be a path such as /reset-password')
          .default('/reset-password'),
      })
      .prefault({}),
    vault: z.object({
      /** Versioned AES-256-GCM keys. Leave out when a `sealer` is given. */
      keys: z.record(z.string(), z.string()).optional(),
      activeKeyVersion: z.number().int().optional(),
      /** Your own encryption (a KMS, an HSM). Replaces `keys` and `activeKeyVersion`. */
      sealer: z
        .custom<Sealer>(
          (value) =>
            typeof value === 'object' &&
            value !== null &&
            ['seal', 'open', 'needsReencrypt'].every(
              (name) => typeof (value as unknown as Record<string, unknown>)[name] === 'function',
            ) &&
            Number.isInteger((value as Sealer).activeKeyVersion) &&
            (value as Sealer).activeKeyVersion >= 1 &&
            (value as Sealer).activeKeyVersion <= 32767,
          {
            message:
              'must have seal, open and needsReencrypt functions and an activeKeyVersion from 1 to 32767',
          },
        )
        .optional(),
      /** How long a token-refresh lock lives if its holder dies. Must exceed `http.timeoutMs`. */
      lockTtlMs: z.number().int().min(5_000).max(300_000).default(30_000),
      /** How long a caller waits for another process's refresh. Must exceed `lockTtlMs`. */
      waitMs: z.number().int().min(5_000).max(600_000).default(35_000),
    }),
    /** Calls to providers (token, JWKS, userinfo, revoke). */
    http: z
      .object({ timeoutMs: z.number().int().min(1_000).max(60_000).default(10_000) })
      .strict()
      .prefault({}),
    oauth: z
      .object({
        /** Time a user has to finish a provider sign-in or link (flow and its cookie). */
        flowTtlSeconds: z.number().int().min(60).max(3600).default(600),
      })
      .strict()
      .prefault({}),
    session: z
      .object({
        idleTtlSeconds: z
          .number()
          .int()
          .min(60)
          .default(7 * 24 * 3600),
        absoluteTtlSeconds: z
          .number()
          .int()
          .min(60)
          .default(30 * 24 * 3600),
        freshSeconds: z
          .number()
          .int()
          .min(0)
          .default(10 * 60),
        cookieName: z
          .string()
          .regex(/^[A-Za-z0-9_-]+$/)
          .default('jba_session'),
        /** `strict` also withholds the cookie on links from other sites (including a provider's return). */
        sameSite: z.enum(['lax', 'strict']).default('lax'),
        /** Shares the session cookie with subdomains (`example.com` for app.example.com and api.example.com). */
        cookieDomain: z
          .string()
          .regex(/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]*[a-z0-9])?$/i, 'must be a host name such as example.com')
          .transform((domain) => domain.toLowerCase())
          .optional(),
        /** Most live sessions a user may hold; signing in past it ends the least recently used. */
        maxPerUser: z.number().int().min(1).max(1000).optional(),
      })
      .prefault({}),
    twoFactor: z
      .object({
        /** Shown in the authenticator app. Default: the host of `baseUrl`. */
        issuer: z.string().trim().min(1).max(100).optional(),
        /**
         * Ask for the second factor after a provider sign-in too. Default true: a user who turned
         * two-step on gets it on every sign-in. `false` leaves multi-factor to the provider.
         */
        applyToOAuthSignIn: z.boolean().default(true),
        /** Time a user has to answer the second step after the first. */
        challengeTtlSeconds: z.number().int().min(60).max(1800).default(300),
        /**
         * `false`: no new enrolment. Users already enrolled keep answering the second step and can
         * still turn it off, so nobody is locked out.
         */
        enabled: z.boolean().default(true),
        /** Backup codes handed out at enrolment and on regeneration. */
        backupCodeCount: z.number().int().min(5).max(20).default(10),
      })
      .strict()
      .prefault({}),
    /**
     * Native (mobile and desktop) apps. Off by default. When on, a request carrying
     * `Authorization: Bearer <session token>` is authenticated by that header alone, never by a
     * cookie, and skips the origin check: browsers never attach that header on their own.
     */
    native: z
      .object({
        enabled: z.boolean().default(false),
        /** Exact addresses a provider sign-in may hand its result back to (the app's redirect). */
        redirects: z.array(appRedirect).default([]),
        /** Life of the one-time code a finished provider sign-in hands to the app. */
        codeTtlSeconds: z.number().int().min(10).max(300).default(60),
        /** Life of the start URL that an app opens to link an account. */
        linkTicketTtlSeconds: z.number().int().min(30).max(600).default(120),
      })
      .strict()
      .prefault({}),
    /**
     * Per-rule changes to the built-in rate limits, keyed by rule name (`sign-in:ip`...): new
     * `limit` and/or `windowSeconds`, or `false` to turn the rule off.
     */
    /** `false`: invite-only. No password sign-up and no new user from a provider sign-in. */
    signUp: z
      .object({ enabled: z.boolean().default(true) })
      .strict()
      .prefault({}),
    /** `false`: providers sign users in but cannot be linked to an account afterwards. */
    accountLinking: z
      .object({ enabled: z.boolean().default(true) })
      .strict()
      .prefault({}),
    rateLimits: z
      .partialRecord(
        z.enum(RATE_RULE_NAMES),
        z.union([
          z.literal(false),
          z
            .object({
              limit: z.number().int().min(1).max(1_000_000),
              windowSeconds: z.number().int().min(1).max(7 * 24 * 3600),
            })
            .partial()
            .strict(),
        ]),
      )
      .default({}),
    emailPassword: z
      .object({
        enabled: z.boolean().default(true),
        requireEmailVerification: z.boolean().default(true),
        minPasswordLength: z.number().int().min(8).max(128).default(10),
        maxPasswordLength: z.number().int().min(8).max(1024).default(128),
        breachedPasswordCheck: z.union([z.literal('hibp'), z.literal(false)]).default('hibp'),
        verificationTtlSeconds: z
          .number()
          .int()
          .min(60)
          .default(24 * 3600),
        resetTtlSeconds: z.number().int().min(60).default(3600),
      })
      .prefault({}),
  })
  .strict()

export type AuthOptions = z.input<typeof optionsSchema>

export interface ResolvedConfig {
  baseUrl: string
  basePath: string
  /** baseUrl plus any extra origins allowed on non-GET requests. */
  trustedOrigins: string[]
  secureCookies: boolean
  ipHeader: { name: string; trustedProxies: number } | undefined
  acknowledgeSingleInstance: boolean
  pages: { verifyEmail: string; resetPassword: string; error: string; twoFactor: string }
  sealer: Sealer
  session: {
    idleTtlSeconds: number
    absoluteTtlSeconds: number
    freshSeconds: number
    /** Final cookie name: `__Host-` prefixed on https (`__Secure-` with a cookie domain). */
    cookieName: string
    sameSite: 'lax' | 'strict'
    cookieDomain: string | undefined
    maxPerUser: number | undefined
  }
  signUp: { enabled: boolean }
  accountLinking: { enabled: boolean }
  emailPassword: z.output<typeof optionsSchema>['emailPassword']
  twoFactor: {
    issuer: string
    applyToOAuthSignIn: boolean
    challengeTtlSeconds: number
    enabled: boolean
    backupCodeCount: number
  }
  native: {
    enabled: boolean
    redirects: string[]
    codeTtlSeconds: number
    linkTicketTtlSeconds: number
  }
  vault: { lockTtlMs: number; waitMs: number }
  http: { timeoutMs: number }
  oauth: { flowTtlSeconds: number }
  rateLimits: RateOverrides
}

/** Validates user options and applies defaults. Throws ConfigError; never echoes secret values. */
export function resolveConfig(input: unknown): ResolvedConfig {
  const parsed = optionsSchema.safeParse(input)
  if (!parsed.success) {
    const lines = parsed.error.issues.map(
      (issue) => `${issue.path.join('.') || '(root)'}: ${issue.message}`,
    )
    throw new ConfigError(`Invalid JustBetterAuth configuration:\n${lines.join('\n')}`)
  }
  const options = parsed.data

  if (options.session.absoluteTtlSeconds < options.session.idleTtlSeconds) {
    throw new ConfigError('session.absoluteTtlSeconds must be at least session.idleTtlSeconds')
  }
  if (options.emailPassword.maxPasswordLength < options.emailPassword.minPasswordLength) {
    throw new ConfigError('emailPassword.maxPasswordLength must be at least minPasswordLength')
  }

  const { keys, activeKeyVersion, sealer } = options.vault
  if ((sealer === undefined) === (keys === undefined)) {
    throw new ConfigError('vault needs either keys (with activeKeyVersion) or a sealer, not both')
  }
  if (sealer !== undefined && activeKeyVersion !== undefined) {
    throw new ConfigError('vault.activeKeyVersion belongs to keys: a sealer reports its own')
  }
  if (keys !== undefined && activeKeyVersion === undefined) {
    throw new ConfigError('vault.activeKeyVersion is required with keys')
  }
  if (options.vault.lockTtlMs <= options.http.timeoutMs) {
    throw new ConfigError('vault.lockTtlMs must exceed http.timeoutMs (a refresh may take that long)')
  }
  if (options.vault.waitMs <= options.vault.lockTtlMs) {
    throw new ConfigError('vault.waitMs must exceed vault.lockTtlMs')
  }

  const secureCookies = options.baseUrl.startsWith('https://')
  const configuredName = options.session.cookieName
  const { cookieDomain } = options.session
  if (configuredName.startsWith('__Host-') && !secureCookies) {
    throw new ConfigError('a __Host- cookie name requires an https baseUrl')
  }
  if (cookieDomain !== undefined) {
    // Browsers drop a cookie whose Domain does not cover the host that sets it.
    const host = new URL(options.baseUrl).hostname
    if (host !== cookieDomain && !host.endsWith(`.${cookieDomain}`)) {
      throw new ConfigError('session.cookieDomain must be the host of baseUrl or a parent of it')
    }
    if (configuredName.startsWith('__Host-')) {
      throw new ConfigError('a __Host- cookie cannot carry a Domain: drop the prefix')
    }
  }
  // `__Host-` pins the cookie to this exact host; a shared cookie gets `__Secure-` instead.
  const prefix = cookieDomain === undefined ? '__Host-' : '__Secure-'
  const cookieName =
    secureCookies && !/^__(Host|Secure)-/.test(configuredName)
      ? `${prefix}${configuredName}`
      : configuredName

  return {
    baseUrl: options.baseUrl,
    basePath: options.basePath,
    trustedOrigins: [...new Set([options.baseUrl, ...options.trustedOrigins])],
    secureCookies,
    ipHeader: options.ipHeader,
    acknowledgeSingleInstance: options.acknowledgeSingleInstance,
    pages: options.pages,
    sealer: sealer ?? createSealer({ keys: keys!, activeKeyVersion: activeKeyVersion! }),
    vault: { lockTtlMs: options.vault.lockTtlMs, waitMs: options.vault.waitMs },
    http: options.http,
    oauth: options.oauth,
    session: {
      ...options.session,
      cookieName,
      cookieDomain,
      maxPerUser: options.session.maxPerUser,
    },
    emailPassword: options.emailPassword,
    twoFactor: {
      issuer: options.twoFactor.issuer ?? new URL(options.baseUrl).host,
      applyToOAuthSignIn: options.twoFactor.applyToOAuthSignIn,
      challengeTtlSeconds: options.twoFactor.challengeTtlSeconds,
      enabled: options.twoFactor.enabled,
      backupCodeCount: options.twoFactor.backupCodeCount,
    },
    signUp: options.signUp,
    accountLinking: options.accountLinking,
    native: options.native,
    rateLimits: options.rateLimits,
  }
}
