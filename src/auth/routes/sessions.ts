import { AuthError } from '../../core/errors'
import { jsonResponse } from '../../core/http'
import { clearSessionCookie } from '../cookies'
import type { AuthRoute } from '../handler'
import { toPublicSession } from '../views'

export const listSessions: AuthRoute = {
  method: 'GET',
  path: '/sessions',
  auth: 'session',
  summary: "List the user's sessions, newest first",
  async handler({ deps, state }) {
    const { user, session } = state!
    const sessions = await deps.storage.sessions.listByUser(user.id)
    return jsonResponse(200, {
      sessions: sessions.map((s) => ({ ...toPublicSession(s), current: s.id === session.id })),
    })
  },
}

/** Only the caller's own sessions are reachable: anything else is 404, so ids cannot be probed. */
export const revokeSession: AuthRoute = {
  method: 'DELETE',
  path: '/sessions/:id',
  auth: 'session',
  summary: 'Sign one session out',
  async handler({ deps, state, params }) {
    const { user, session } = state!
    const target = (await deps.storage.sessions.listByUser(user.id)).find((s) => s.id === params.id)
    if (!target) throw new AuthError('NOT_FOUND')
    await deps.sessions.revoke(target.id)
    await deps.runHook('session.revoked', {
      userId: user.id,
      sessionId: target.id,
      reason: 'revoked',
    })
    const headers: Array<[string, string]> =
      target.id === session.id ? [clearSessionCookie(deps)] : []
    return jsonResponse(200, { status: 'revoked' }, headers)
  },
}

export const revokeOtherSessions: AuthRoute = {
  method: 'POST',
  path: '/sessions/revoke-others',
  auth: 'session',
  summary: 'Sign every other session out',
  async handler({ deps, state }) {
    const { user, session } = state!
    const others = (await deps.storage.sessions.listByUser(user.id)).filter(
      (s) => s.id !== session.id,
    )
    const count = await deps.sessions.revokeAll(user.id, { except: session.id })
    // runHook never throws, so one failing hook cannot stop the others.
    await Promise.all(
      others.map((other) =>
        deps.runHook('session.revoked', {
          userId: user.id,
          sessionId: other.id,
          reason: 'revoke_others',
        }),
      ),
    )
    return jsonResponse(200, { status: 'revoked', count })
  },
}
