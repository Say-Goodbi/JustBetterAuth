import { AuthError } from '../core/errors'
import { buildDeps } from './deps'
import { createHandler } from './handler'
import { buildOpenApi } from './openapi'
import { builtInRoutes } from './routes'
import { listAccounts, revokeAtProvider, unlinkAccount, updateAccount } from './accounts'
import { createVault } from './vault'
import { createUser } from './create-user'
import { resolveSession } from './session-state'
import type { Auth, AuthOptions } from './types'
import { toPublicSession, toPublicUser } from './views'

/** Types a configuration kept in its own file; returns it unchanged. */
export const defineAuthConfig = (options: AuthOptions): AuthOptions => options

export function createAuth(options: AuthOptions): Auth {
  const deps = buildDeps(options)
  const { config } = deps

  const routes = builtInRoutes(config)
  const handle = createHandler(deps, routes)

  return {
    handler: handle,
    openapi: () => buildOpenApi(config, routes),
    vault: createVault(deps),
    api: {
      async getSession(headers, opts) {
        const state = await resolveSession(deps, headers, opts)
        return state
          ? { user: toPublicUser(state.user), session: toPublicSession(state.session) }
          : null
      },
      listAccounts: (userId) => listAccounts(deps, userId),
      updateAccount: (userId, accountId, patch) => updateAccount(deps, userId, accountId, patch),
      unlinkAccount: (userId, accountId) => unlinkAccount(deps, userId, accountId),
      async listSessions(userId) {
        return (await deps.storage.sessions.listByUser(userId)).map(toPublicSession)
      },
      async revokeSession(userId, sessionId) {
        const target = (await deps.storage.sessions.listByUser(userId)).find(
          (session) => session.id === sessionId,
        )
        if (!target) throw new AuthError('NOT_FOUND')
        await deps.sessions.revoke(target.id)
      },
      async revokeAllSessions(userId, options) {
        await deps.sessions.revokeAll(userId, options)
      },
      createUser: (input) => createUser(deps, input),
      async deleteUser(userId) {
        // The provider grants end with the user (best effort), then the rows cascade.
        const accounts = await deps.storage.accounts.listByUser(userId)
        await Promise.all(accounts.map((account) => revokeAtProvider(deps, account)))
        await deps.storage.users.delete(userId)
      },
      async cleanup(now = deps.clock()) {
        return {
          sessions: await deps.storage.sessions.deleteExpired(now),
          verifications: await deps.storage.verifications.deleteExpired(now),
        }
      },
      requireFresh(session) {
        if (
          deps.clock().getTime() - session.createdAt.getTime() >
          config.session.freshSeconds * 1000
        ) {
          throw new AuthError('REAUTH_REQUIRED')
        }
      },
    },
  }
}
