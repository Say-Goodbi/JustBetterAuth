import { readCookie } from '../session/cookie'
import type { Session } from '../storage/types'
import type { Deps, SessionState } from './types'

const BEARER = /^bearer (\S+)$/i

/**
 * A native-app request: `native.enabled` and an `Authorization: Bearer` or `x-jba-client: native`
 * header. Its session comes from the bearer header only and a new one is answered in the body,
 * never as a cookie: nothing about it is ambient, so the origin check does not apply.
 */
export function isNativeRequest(deps: Deps, headers: Headers): boolean {
  return (
    deps.config.native.enabled &&
    (/^bearer /i.test(headers.get('authorization') ?? '') ||
      headers.get('x-jba-client') === 'native')
  )
}

function sessionToken(deps: Deps, headers: Headers): string | null {
  if (isNativeRequest(deps, headers)) {
    return BEARER.exec(headers.get('authorization')!)?.[1] ?? null
  }
  return readCookie(headers.get('cookie'), deps.config.session.cookieName)
}

/**
 * The live session the request's bearer token or cookie points at, whatever its second-factor
 * state. Used to revoke it (sign-out, a new sign-in); everything that grants access goes through
 * `resolveSession`.
 */
export async function currentSession(deps: Deps, headers: Headers): Promise<Session | null> {
  return deps.sessions.validate(sessionToken(deps, headers))
}

/**
 * The signed-in user for a request's bearer token or cookies, or null. A session whose user requires a second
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
