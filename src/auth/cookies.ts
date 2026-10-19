import { serializeClearCookie, serializeSessionCookie } from '../session/cookie'
import type { Deps } from './types'

/** Cookie lives until the absolute cap; the server enforces the (sliding) idle expiry. */
export function sessionCookie(deps: Deps, token: string): [string, string] {
  const { cookieName, absoluteTtlSeconds } = deps.config.session
  return [
    'set-cookie',
    serializeSessionCookie(cookieName, token, absoluteTtlSeconds, {
      secure: deps.config.secureCookies,
    }),
  ]
}

export function clearSessionCookie(deps: Deps): [string, string] {
  return [
    'set-cookie',
    serializeClearCookie(deps.config.session.cookieName, { secure: deps.config.secureCookies }),
  ]
}
