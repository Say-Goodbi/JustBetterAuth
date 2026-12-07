import { AuthError } from '../core/errors'
import { randomToken } from '../crypto/random'
import { refreshAccessToken } from '../oauth/refresh'
import { StorageError, type Account } from '../storage/types'
import { sealTokens } from './oauth-accounts'
import type { Deps } from './types'

export interface GetAccessTokenOptions {
  userId: string
  provider: string
  /** Required when the user has more than one usable account for the provider. */
  accountId?: string
  /** `SCOPE_MISSING` when the grant lacks any of these. */
  requiredScopes?: string[]
  /** Refresh even if the stored token looks valid (the upstream said 401). */
  forceRefresh?: boolean
}

export interface AccessToken {
  token: string
  expiresAt: Date | null
  scopes: string[]
  accountId: string
}

/** Throw this from the callback of `withAccessToken` when the upstream rejected the token (401). */
export class UpstreamUnauthorized extends Error {
  constructor() {
    super('upstream rejected the access token')
    this.name = 'UpstreamUnauthorized'
  }
}

export interface Vault {
  getAccessToken(options: GetAccessTokenOptions): Promise<AccessToken>
  /** Runs `fn` with a token; on `UpstreamUnauthorized` refreshes once and runs it again. */
  withAccessToken<T>(options: GetAccessTokenOptions, fn: (token: string) => Promise<T>): Promise<T>
  /** Encrypts an app's own secret with the same keys and AAD rule (`${rowId}:${column}`). */
  seal(args: {
    rowId: string
    column: string
    plaintext: string
  }): Promise<{ ciphertext: Uint8Array; keyVersion: number }>
  open(args: {
    rowId: string
    column: string
    ciphertext: Uint8Array
    keyVersion: number
  }): Promise<string>
  /** After a key rotation: rewrites every account sealed with an older key under the active one. */
  reencryptAll(options?: { batchSize?: number }): Promise<{ rewritten: number }>
}

export interface VaultTiming {
  /** Tokens that expire within this window are refreshed first. */
  skewMs: number
  /** How long a refresh lock lives if its holder dies. */
  lockTtlMs: number
  pollMs: number
  /** How long to wait for another process's refresh before giving up. */
  waitMs: number
}

// The lock must outlive a provider call that runs to its 10 s timeout plus the database work, or a
// second process refreshes with the same refresh token. A caller must be able to wait out the
// lock of a holder that died: waitMs > lockTtlMs.
export const DEFAULT_TIMING: VaultTiming = {
  skewMs: 60_000,
  lockTtlMs: 30_000,
  pollMs: 50,
  waitMs: 35_000,
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))
const lockKey = (accountId: string) => `lock:refresh:${accountId}`

export function createVault(deps: Deps, timing: Partial<VaultTiming> = {}): Vault {
  const { skewMs, lockTtlMs, pollMs, waitMs } = { ...DEFAULT_TIMING, ...deps.config.vault, ...timing }
  const { sealer } = deps.config
  /** One refresh per account per process, however many callers ask at once. */
  const inflight = new Map<string, Promise<Account>>()

  /** The account to use. Another user's account id is "not found", so ids cannot be probed. */
  async function select(options: GetAccessTokenOptions): Promise<Account> {
    const owned = (await deps.storage.accounts.listByUser(options.userId)).filter(
      (account) => account.provider === options.provider && account.status !== 'revoked',
    )
    if (options.accountId !== undefined) {
      const chosen = owned.find((account) => account.id === options.accountId)
      if (!chosen) throw new AuthError('ACCOUNT_NOT_FOUND')
      if (chosen.status === 'needs_reauth') throw new AuthError('NEEDS_REAUTH')
      return chosen
    }
    if (owned.length === 0) throw new AuthError('ACCOUNT_NOT_FOUND')
    const active = owned.filter((account) => account.status === 'active')
    if (active.length === 0) throw new AuthError('NEEDS_REAUTH')
    if (active.length > 1) {
      throw new AuthError('ACCOUNT_AMBIGUOUS', undefined, {
        candidates: active.map(({ id, label, email }) => ({ id, label, email })),
      })
    }
    return active[0]!
  }

  function checkScopes(account: Account, required: string[] | undefined): void {
    const missing = (required ?? []).filter((scope) => !account.scopes.includes(scope))
    if (missing.length > 0) throw new AuthError('SCOPE_MISSING', undefined, { missing })
  }

  const isFresh = (account: Account) =>
    account.expiresAt === null || account.expiresAt.getTime() - deps.clock().getTime() > skewMs

  async function markNeedsReauth(account: Account): Promise<void> {
    await deps.storage.accounts.update(account.id, {
      status: 'needs_reauth',
      updatedAt: deps.clock(),
    })
    await deps.runHook('account.needsReauth', {
      userId: account.userId,
      accountId: account.id,
      provider: account.provider,
    })
  }

  const changedSince = (current: Account, row: Account) =>
    (current.lastRefreshedAt?.getTime() ?? null) !== (row.lastRefreshedAt?.getTime() ?? null) ||
    current.updatedAt.getTime() !== row.updatedAt.getTime() ||
    current.status !== row.status

  /** Runs with the refresh lock held. Returns the account as it is after the refresh. */
  async function refreshLocked(
    accountId: string,
    force: boolean,
    seenRefreshAt: number | null,
  ): Promise<Account> {
    // Another process may have refreshed while we waited for the lock.
    const row = await deps.storage.accounts.byId(accountId)
    if (!row) throw new AuthError('ACCOUNT_NOT_FOUND')
    if (row.status === 'needs_reauth') throw new AuthError('NEEDS_REAUTH')
    if ((row.lastRefreshedAt?.getTime() ?? null) !== seenRefreshAt) return row
    if (!force && isFresh(row)) return row

    if (!row.refreshTokenEnc) {
      // An expired token with nothing to refresh it with: the connection is over.
      await markNeedsReauth(row)
      throw new AuthError('NEEDS_REAUTH')
    }
    const provider = deps.providers.get(row.provider)
    if (!provider) throw new AuthError('PROVIDER_UNAVAILABLE')
    let refreshToken: string
    try {
      refreshToken = await sealer.open({
        rowId: row.id,
        column: 'refresh',
        ciphertext: row.refreshTokenEnc,
        keyVersion: row.encKeyVersion,
      })
    } catch (error) {
      // Unreadable (its key was retired, or the row is damaged): it can never refresh anything.
      if (error instanceof AuthError && error.code === 'DECRYPT_FAILED') {
        await markNeedsReauth(row)
        throw new AuthError('NEEDS_REAUTH')
      }
      throw error
    }

    let tokens
    try {
      tokens = await refreshAccessToken({
        provider,
        refreshToken,
        scopes: row.scopes,
        http: deps.http,
      })
    } catch (error) {
      if (error instanceof AuthError && error.code === 'NEEDS_REAUTH') {
        // Only blame the account if nobody has changed it since we read it. If our lock expired
        // during a slow refresh, the other refresher has just stored a working token set, and the
        // "dead" token we presented is the one it replaced.
        const current = await deps.storage.accounts.byId(row.id)
        if (current && changedSince(current, row)) return current
        await markNeedsReauth(row)
      }
      throw error
    }

    // One write: the new access token, the new refresh token if there is one (the old one is kept
    // and re-encrypted otherwise), expiry, key version and the time of this refresh.
    const sealed = await sealTokens(deps, row.id, tokens, row)
    const now = deps.clock()
    return deps.storage.accounts.update(row.id, {
      ...sealed,
      status: 'active',
      lastRefreshedAt: now,
      updatedAt: now,
    })
  }

  /** Takes the cross-process lock, or waits for whoever holds it to finish (or die). */
  async function refresh(account: Account, force: boolean): Promise<Account> {
    const seenRefreshAt = account.lastRefreshedAt?.getTime() ?? null
    const owner = randomToken(16)
    const deadline = Date.now() + waitMs
    for (;;) {
      if (await deps.kv.setNx(lockKey(account.id), owner, lockTtlMs)) {
        try {
          return await refreshLocked(account.id, force, seenRefreshAt)
        } finally {
          // A failing release must not hide the outcome (a rotated token may already be stored);
          // the lock expires on its own.
          await deps.kv.delIfEquals(lockKey(account.id), owner).catch((error: unknown) => {
            deps.logger.log('warn', 'vault.lock_release_failed', {
              name: error instanceof Error ? error.name : typeof error,
            })
          })
        }
      }
      await sleep(pollMs)
      const row = await deps.storage.accounts.byId(account.id)
      if (!row) throw new AuthError('ACCOUNT_NOT_FOUND')
      if (row.status === 'needs_reauth') throw new AuthError('NEEDS_REAUTH')
      if ((row.lastRefreshedAt?.getTime() ?? null) !== seenRefreshAt) return row
      if (Date.now() >= deadline) throw new AuthError('REFRESH_TIMEOUT')
    }
  }

  /** One refresh per account and kind per process; a forced caller never inherits an unforced one. */
  function refreshShared(account: Account, force: boolean): Promise<Account> {
    const key = `${account.id}:${force ? 'force' : 'normal'}`
    let pending = inflight.get(key)
    if (!pending) {
      pending = refresh(account, force).finally(() => inflight.delete(key))
      inflight.set(key, pending)
    }
    return pending
  }

  async function getAccessToken(options: GetAccessTokenOptions): Promise<AccessToken> {
    let account = await select(options)
    checkScopes(account, options.requiredScopes)

    let refreshed = false
    if (options.forceRefresh || !isFresh(account)) {
      account = await refreshShared(account, options.forceRefresh === true)
      refreshed = true
      checkScopes(account, options.requiredScopes)
    }

    const openAccess = (row: Account) =>
      sealer.open({
        rowId: row.id,
        column: 'access',
        ciphertext: row.accessTokenEnc,
        keyVersion: row.encKeyVersion,
      })
    let token: string
    try {
      token = await openAccess(account)
    } catch (error) {
      // An unreadable access token is as good as an expired one: get a new one if we can.
      if (refreshed || !(error instanceof AuthError && error.code === 'DECRYPT_FAILED')) throw error
      account = await refreshShared(account, true)
      checkScopes(account, options.requiredScopes)
      token = await openAccess(account)
    }
    return { token, expiresAt: account.expiresAt, scopes: account.scopes, accountId: account.id }
  }

  async function reencryptAll(
    options: { batchSize?: number } = {},
  ): Promise<{ rewritten: number }> {
    const batchSize = options.batchSize ?? 100
    const active = sealer.activeKeyVersion
    const skipped = new Set<string>()
    let rewritten = 0
    for (;;) {
      const batch = (
        await deps.storage.accounts.listStaleKeys(active, batchSize + skipped.size)
      ).filter((account) => !skipped.has(account.id))
      if (batch.length === 0) break
      for (const listed of batch.slice(0, batchSize)) {
        const owner = randomToken(16)
        // The refresh lock keeps this from overwriting a refresh that lands between listing and writing.
        if (!(await deps.kv.setNx(lockKey(listed.id), owner, lockTtlMs))) {
          skipped.add(listed.id) // being refreshed right now; a later run picks it up
          continue
        }
        try {
          const account = await deps.storage.accounts.byId(listed.id)
          if (!account || account.encKeyVersion === active) continue // gone, or already under the active key
          const access = await sealer.open({
            rowId: account.id,
            column: 'access',
            ciphertext: account.accessTokenEnc,
            keyVersion: account.encKeyVersion,
          })
          const refresh = account.refreshTokenEnc
            ? await sealer.open({
                rowId: account.id,
                column: 'refresh',
                ciphertext: account.refreshTokenEnc,
                keyVersion: account.encKeyVersion,
              })
            : null
          const newAccess = await sealer.seal({
            rowId: account.id,
            column: 'access',
            plaintext: access,
          })
          const newRefresh = refresh
            ? await sealer.seal({ rowId: account.id, column: 'refresh', plaintext: refresh })
            : null
          await deps.storage.accounts.update(account.id, {
            accessTokenEnc: newAccess.ciphertext,
            refreshTokenEnc: newRefresh?.ciphertext ?? null,
            encKeyVersion: newAccess.keyVersion,
          })
          rewritten++
        } catch (error) {
          // A row whose old key is gone cannot be rewritten, and one deleted meanwhile needs nothing.
          const gone = error instanceof StorageError && error.code === 'not_found'
          if (!gone && !(error instanceof AuthError && error.code === 'DECRYPT_FAILED')) throw error
          skipped.add(listed.id)
        } finally {
          await deps.kv.delIfEquals(lockKey(listed.id), owner).catch(() => undefined)
        }
      }
    }
    return { rewritten }
  }

  return {
    getAccessToken,
    async withAccessToken(options, fn) {
      const first = await getAccessToken(options)
      try {
        return await fn(first.token)
      } catch (error) {
        if (!(error instanceof UpstreamUnauthorized)) throw error
        const second = await getAccessToken({ ...options, forceRefresh: true })
        return fn(second.token)
      }
    },
    seal: (args) => sealer.seal(args),
    open: (args) => sealer.open(args),
    reencryptAll,
  }
}
