/// <reference path="../auth-alias.d.ts" />
import { createError, getRequestHeaders, type H3Event } from 'h3'
import auth from '#justbetterauth/auth'
import type { Auth } from '../../../../auth/types'

const instance = auth as Auth

export type UserSession = NonNullable<Awaited<ReturnType<Auth['api']['getSession']>>>

/** The app's auth instance (`auth.api`, `auth.vault`, ...). */
export function useServerAuth(): Auth {
  return instance
}

/** Headers of the incoming request as a Web `Headers` (what `auth.api.getSession` reads the session from). */
function headersOf(event: H3Event): Headers {
  const headers = new Headers()
  for (const [name, value] of Object.entries(getRequestHeaders(event))) {
    if (typeof value === 'string') headers.set(name, value)
  }
  return headers
}

/**
 * The signed-in user and session, or `null`, from the cookie or, with `native.enabled`, a bearer
 * token. Looked up once per request and credential. SSR sub-requests share their page's
 * `event.context`, so the cache is keyed by the cookie and authorization headers; a session changed
 * server-side inside the same request (an in-process sign-out) is still answered from the cache.
 */
export async function getUserSession(event: H3Event): Promise<UserSession | null> {
  const headers = headersOf(event)
  const key = `${headers.get('cookie') ?? ''}\n${headers.get('authorization') ?? ''}`
  const cached = event.context.jbaSession
  if (cached !== undefined && event.context.jbaSessionKey === key) return cached
  const session = await instance.api.getSession(headers)
  event.context.jbaSession = session
  event.context.jbaSessionKey = key
  return session
}

/** Like `getUserSession`, but answers 401 for an anonymous request. */
export async function requireUserSession(event: H3Event): Promise<UserSession> {
  const session = await getUserSession(event)
  if (!session) {
    throw createError({
      statusCode: 401,
      statusMessage: 'Unauthorized',
      data: { code: 'UNAUTHENTICATED' },
    })
  }
  return session
}

/** For sensitive actions: also needs a recent sign-in (401 `REAUTH_REQUIRED` otherwise). */
export async function requireFreshSession(event: H3Event): Promise<UserSession> {
  const session = await requireUserSession(event)
  try {
    instance.api.requireFresh(session.session)
  } catch {
    throw createError({
      statusCode: 401,
      statusMessage: 'Unauthorized',
      data: { code: 'REAUTH_REQUIRED' },
    })
  }
  return session
}
