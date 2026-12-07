import { jsonResponse } from '../core/http'
import { serializeClearCookie, serializeSessionCookie } from '../session/cookie'
import { isNativeRequest } from './session-state'
import type { Deps, RouteContext } from './types'

const sessionFlags = (deps: Deps) => ({
  secure: deps.config.secureCookies,
  sameSite: deps.config.session.sameSite === 'strict' ? ('Strict' as const) : ('Lax' as const),
  domain: deps.config.session.cookieDomain,
})

/** Cookie lives until the absolute cap; the server enforces the (sliding) idle expiry. */
export function sessionCookie(deps: Deps, token: string): [string, string] {
  const { cookieName, absoluteTtlSeconds } = deps.config.session
  return [
    'set-cookie',
    serializeSessionCookie(cookieName, token, absoluteTtlSeconds, sessionFlags(deps)),
  ]
}

export function clearSessionCookie(deps: Deps): [string, string] {
  return [
    'set-cookie',
    serializeClearCookie(deps.config.session.cookieName, sessionFlags(deps)),
  ]
}

/**
 * Answers with a new session token: as the cookie for a browser, or as `sessionToken` in the body
 * for a native app, which has no cookie jar to put it in. A browser never sees it in a body.
 */
export function sessionAnswer(
  context: RouteContext,
  body: Record<string, unknown>,
  token: string,
): Response {
  const { deps, request } = context
  return isNativeRequest(deps, request.headers)
    ? jsonResponse(200, { ...body, sessionToken: token })
    : jsonResponse(200, body, [sessionCookie(deps, token)])
}
