import { resolveConfig } from '../core/config'
import { ConfigError } from '../core/errors'
import { systemClock } from '../core/clock'
import { consoleSink, createLogger } from '../core/log'
import { createRateLimiter } from '../core/rate-limit'
import { checkBreachedPassword } from '../password/breached'
import { createArgon2Hasher, createPasswordVerifier, type PasswordHasher } from '../password/hasher'
import { createJwksSource } from '../oauth/jwks'
import { withTimeout } from '../oauth/http'
import { assertValidProvider } from '../oauth/provider'
import { createSessionManager } from '../session/manager'
import type { OAuthProvider } from '../oauth/provider'
import type { AuthOptions, Deps } from './types'

/**
 * Loads a hasher on first use (so `createAuth` stays synchronous). A failed load is not
 * remembered: the next call tries again instead of failing until the process restarts.
 */
export function lazyHasher(load: () => Promise<PasswordHasher>): PasswordHasher {
  let loading: Promise<PasswordHasher> | undefined
  let ready: PasswordHasher | undefined
  const get = () => {
    loading ??= load().then(
      (hasher) => (ready = hasher),
      (error: unknown) => {
        loading = undefined
        throw error
      },
    )
    return loading
  }
  return {
    hash: async (password) => (await get()).hash(password),
    verify: async (hash, password) => (await get()).verify(hash, password),
    // Only called after a successful verify, which has loaded the hasher.
    needsRehash: (hash) => ready?.needsRehash(hash) ?? false,
  }
}

const isTest = () => globalThis.process?.env?.NODE_ENV === 'test'
const isProduction = () => globalThis.process?.env?.NODE_ENV === 'production'

/** Validates the options and wires every dependency the routes use. Throws ConfigError. */
export function buildDeps(options: AuthOptions): Deps {
  const {
    storage,
    kv,
    providers: providerList = [],
    fetch: fetchImpl,
    sendEmail,
    hooks = {},
    logger: sink,
    clock,
    ...rest
  } = options
  const { hasher: customHasher, ...emailPassword } = rest.emailPassword ?? {}
  const config = resolveConfig({ ...rest, emailPassword })

  if ((storage.volatile || kv.volatile) && isProduction() && !config.acknowledgeSingleInstance) {
    throw new ConfigError(
      'the in-memory storage and Kv lose their data on restart and cannot be shared between ' +
        'instances; use real adapters, or set acknowledgeSingleInstance: true',
    )
  }

  const providers = new Map<string, OAuthProvider>()
  for (const provider of providerList.filter((p) => p.enabled !== false)) {
    assertValidProvider(provider)
    if (providers.has(provider.id)) throw new ConfigError(`duplicate provider id "${provider.id}"`)
    providers.set(provider.id, provider)
  }
  const http = withTimeout(
    (input, init) => (fetchImpl ?? fetch)(input, init),
    config.http.timeoutMs,
  )

  const now = clock ?? systemClock
  const logger = createLogger(sink ?? (isTest() ? undefined : consoleSink))
  const hasher = customHasher ?? lazyHasher(() => createArgon2Hasher())
  const policy = {
    minLength: config.emailPassword.minPasswordLength,
    maxLength: config.emailPassword.maxPasswordLength,
  }
  let warnedBreachCheck = false

  const deps: Deps = {
    config,
    storage,
    kv,
    clock: now,
    logger,
    sessions: createSessionManager({
      storage,
      clock: now,
      idleTtlSeconds: config.session.idleTtlSeconds,
      absoluteTtlSeconds: config.session.absoluteTtlSeconds,
      freshSeconds: config.session.freshSeconds,
      maxPerUser: config.session.maxPerUser,
      onEvicted: (session) =>
        deps.runHook('session.revoked', {
          userId: session.userId,
          sessionId: session.id,
          reason: 'session_limit',
        }),
    }),
    limiter: createRateLimiter(kv, now, config.rateLimits),
    hasher,
    verifier: createPasswordVerifier(hasher, policy),
    policy,
    providers,
    hooks,
    http,
    jwks: createJwksSource({ kv, http }),
    async checkBreached(password) {
      if (config.emailPassword.breachedPasswordCheck !== 'hibp') return 'ok'
      return checkBreachedPassword(password, {
        ...(fetchImpl ? { fetch: fetchImpl } : {}),
        onUnavailable(reason) {
          if (warnedBreachCheck) return
          warnedBreachCheck = true
          logger.log('warn', 'password.breach_check_unavailable', { reason })
        },
      })
    },
    sendEmail(message) {
      // Never awaited: waiting would make "known address" slower than "unknown address".
      if (!sendEmail) {
        logger.log('warn', 'email.not_configured', { type: message.type })
        return
      }
      void Promise.resolve()
        .then(() => sendEmail(message))
        .catch((error: unknown) =>
          logger.log('error', 'email.send_failed', {
            type: message.type,
            name: error instanceof Error ? error.name : typeof error,
          }),
        )
    },
    async runHook(name, event) {
      const hook = hooks[name] as ((event: unknown) => void | Promise<void>) | undefined
      if (!hook) return
      try {
        await hook(event)
      } catch (error) {
        logger.log('error', 'hook.failed', {
          hook: name,
          name: error instanceof Error ? error.name : typeof error,
        })
      }
    },
  }

  return deps
}
