import { readCookie } from '../session/cookie'
import type { Session } from '../storage/types'
import type { Deps, SessionState } from './types'

/**
 * The live session the request's cookie points at, whatever its second-factor state. Used to
 * revoke it (sign-out, a new sign-in); everything that grants access goes through `resolveSession`.
 */
export async function currentSession(deps: Deps, headers: Headers): Promise<Session | null> {
  const token = readCookie(headers.get('cookie'), deps.config.session.cookieName)
  return deps.sessions.validate(token)
}

/**
 * The signed-in user for a request's cookies, or null. A session whose user requires a second
 * factor that was not completed is treated as no session unless `allowPendingMfa`.
 */
export async function resolveSession(
  deps: Deps,
  headers: Headers,
  options: { allowPendingMfa?: boolean } = {},
): Promise<SessionState | null> {
  const session = await currentSession(deps, headers)
  if (!session) return null
  const user = await deps.storage.users.byId(session.userId)
  if (!user) return null
  if (user.twoFactorEnabled && session.mfaVerifiedAt === null && !options.allowPendingMfa) {
    return null
  }
  return { user, session }
}
