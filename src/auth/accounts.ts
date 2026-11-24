import { z } from 'zod'
import { AuthError } from '../core/errors'
import { randomToken } from '../crypto/random'
import { request } from '../oauth/http'
import { StorageError, type Account } from '../storage/types'
import { cleanText } from './oauth-accounts'
import type { Deps, PublicAccount } from './types'
import { toPublicAccount } from './views'

export const accountPatch = z
  .object({ label: z.string().max(200).optional(), isLoginIdentity: z.boolean().optional() })
  .refine((patch) => patch.label !== undefined || patch.isLoginIdentity !== undefined, {
    message: 'nothing to change',
  })

export type AccountPatchInput = z.infer<typeof accountPatch>

async function owned(deps: Deps, userId: string, accountId: string): Promise<Account> {
  const account = (await deps.storage.accounts.listByUser(userId)).find((a) => a.id === accountId)
  if (!account) throw new AuthError('ACCOUNT_NOT_FOUND') // another user's id looks the same
  return account
}

/** A user must always keep a way to sign in: a password, or at least one sign-in account. */
async function assertKeepsALoginMethod(
  deps: Deps,
  userId: string,
  leaving: Account,
): Promise<void> {
  if (!leaving.isLoginIdentity) return
  const user = await deps.storage.users.byId(userId)
  if (user?.passwordHash) return
  // Only accounts that can actually sign the user in count: of a provider this server still has.
  const others = (await deps.storage.accounts.listByUser(userId)).filter(
    (a) => a.id !== leaving.id && a.isLoginIdentity && deps.providers.has(a.provider),
  )
  if (others.length === 0) throw new AuthError('LAST_LOGIN_METHOD')
}

export async function listAccounts(deps: Deps, userId: string): Promise<PublicAccount[]> {
  return (await deps.storage.accounts.listByUser(userId)).map(toPublicAccount)
}

/**
 * "Count the ways to sign in, then change one" is check-then-act: two requests at once could each
 * see the other's account and both remove theirs. Changes to one user's accounts therefore run one
 * at a time, across servers, under a short Kv lock.
 */
async function withUserLock<T>(deps: Deps, userId: string, fn: () => Promise<T>): Promise<T> {
  const key = `lock:accounts:${userId}`
  const owner = randomToken(16)
  const deadline = Date.now() + 5_000
  while (!(await deps.kv.setNx(key, owner, 10_000))) {
    if (Date.now() >= deadline)
      throw new AuthError('RATE_LIMITED', undefined, { retryAfterSeconds: 1 })
    await new Promise((resolve) => setTimeout(resolve, 25))
  }
  try {
    return await fn()
  } finally {
    await deps.kv.delIfEquals(key, owner).catch(() => undefined)
  }
}

export async function updateAccount(
  deps: Deps,
  userId: string,
  accountId: string,
  patch: AccountPatchInput,
): Promise<PublicAccount> {
  return withUserLock(deps, userId, () => updateAccountLocked(deps, userId, accountId, patch))
}

async function updateAccountLocked(
  deps: Deps,
  userId: string,
  accountId: string,
  patch: AccountPatchInput,
): Promise<PublicAccount> {
  const account = await owned(deps, userId, accountId)
  const changes: { label?: string; isLoginIdentity?: boolean; updatedAt?: Date } = {}

  if (patch.label !== undefined) {
    const label = [...cleanText(patch.label)].slice(0, 100).join('')
    if (label === '') throw new AuthError('VALIDATION_ERROR', 'The label cannot be empty.')
    changes.label = label
  }

  if (patch.isLoginIdentity !== undefined && patch.isLoginIdentity !== account.isLoginIdentity) {
    if (patch.isLoginIdentity) {
      const accounts = await deps.storage.accounts.listByUser(userId)
      const taken = accounts.some(
        (a) => a.id !== account.id && a.provider === account.provider && a.isLoginIdentity,
      )
      if (taken) {
        throw new AuthError(
          'VALIDATION_ERROR',
          'Another account of this provider is your sign-in account.',
          {
            reason: 'login_identity_exists',
          },
        )
      }
    } else {
      await assertKeepsALoginMethod(deps, userId, account)
    }
    changes.isLoginIdentity = patch.isLoginIdentity
  }

  if (Object.keys(changes).length === 0) return toPublicAccount(account)
  try {
    return toPublicAccount(
      await deps.storage.accounts.update(account.id, { ...changes, updatedAt: deps.clock() }),
    )
  } catch (error) {
    if (error instanceof StorageError && error.code === 'conflict') {
      throw new AuthError(
        'VALIDATION_ERROR',
        'Another account of this provider is your sign-in account.',
        {
          reason: 'login_identity_exists',
        },
      )
    }
    throw error
  }
}

/**
 * Forgets the account, then tells the provider to drop the grant (best effort: an unreachable or
 * unsupporting provider never blocks unlinking). The last way to sign in cannot be removed.
 */
export async function unlinkAccount(deps: Deps, userId: string, accountId: string): Promise<void> {
  // The provider call happens after the lock is released: it can take two 10 s timeouts, longer
  // than the lock lives, and a lock that expires mid-unlink lets a second unlink pass the check.
  const account = await withUserLock(deps, userId, () =>
    unlinkAccountLocked(deps, userId, accountId),
  )
  await revokeAtProvider(deps, account)
  await deps.runHook('account.unlinked', {
    userId,
    accountId: account.id,
    provider: account.provider,
  })
}

/** Checks and deletes under the user lock; returns the deleted row so its grant can be revoked. */
async function unlinkAccountLocked(
  deps: Deps,
  userId: string,
  accountId: string,
): Promise<Account> {
  const account = await owned(deps, userId, accountId)
  await assertKeepsALoginMethod(deps, userId, account)
  await deps.storage.accounts.delete(account.id)
  return account
}

/** Refresh token first (it also ends the access token at most providers), then the access token. */
export async function revokeAtProvider(deps: Deps, account: Account): Promise<void> {
  const provider = deps.providers.get(account.provider)
  if (!provider?.revoke) return
  const { sealer } = deps.config
  const tokens: Array<['refresh' | 'access', string]> = []
  try {
    if (account.refreshTokenEnc) {
      tokens.push([
        'refresh',
        await sealer.open({
          rowId: account.id,
          column: 'refresh',
          ciphertext: account.refreshTokenEnc,
          keyVersion: account.encKeyVersion,
        }),
      ])
    }
    tokens.push([
      'access',
      await sealer.open({
        rowId: account.id,
        column: 'access',
        ciphertext: account.accessTokenEnc,
        keyVersion: account.encKeyVersion,
      }),
    ])
  } catch {
    deps.logger.log('warn', 'account.revoke_skipped', {
      provider: account.provider,
      reason: 'unreadable_tokens',
    })
    return
  }
  for (const [kind, token] of tokens) {
    try {
      await request(
        deps.http,
        provider.revoke.url,
        provider.revoke.buildRequest(token, kind, provider),
      )
    } catch (error) {
      deps.logger.log('warn', 'account.revoke_failed', {
        provider: account.provider,
        kind,
        name: error instanceof Error ? error.name : typeof error,
      })
    }
  }
}
