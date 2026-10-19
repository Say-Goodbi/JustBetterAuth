import { jsonResponse } from '../../core/http'
import { clearSessionCookie } from '../cookies'
import type { AuthRoute } from '../handler'
import { currentSession } from '../session-state'
import { toPublicSession, toPublicUser } from '../views'

export const signOut: AuthRoute = {
  method: 'POST',
  path: '/sign-out',
  auth: 'none',
  summary: 'Sign this session out',
  async handler(context) {
    const { deps } = context
    const held = await currentSession(deps, context.request.headers)
    if (held) {
      await deps.sessions.revoke(held.id)
      await deps.runHook('session.revoked', {
        userId: held.userId,
        sessionId: held.id,
        reason: 'sign_out',
      })
    }
    return jsonResponse(200, { status: 'signed_out' }, [clearSessionCookie(deps)])
  },
}

export const getSession: AuthRoute = {
  method: 'GET',
  path: '/session',
  auth: 'none',
  summary: 'The current user and session, or null',
  async handler({ state }) {
    return jsonResponse(
      200,
      state ? { user: toPublicUser(state.user), session: toPublicSession(state.session) } : null,
    )
  },
}
