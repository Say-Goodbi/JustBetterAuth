import type { H3Error } from 'h3'

/**
 * h3 reports anything an app route throws that is not its own error as "unhandled", and Nitro then
 * hides its status message and data. For an `AuthError` from `auth.vault` or `auth.api` (say
 * `SCOPE_MISSING` or `NEEDS_REAUTH`) the client needs the code: expose it, as `data.code`. Server
 * errors (5xx) stay hidden. Matched by shape, so a second copy of the library still counts.
 */
export function exposeAuthError(error: H3Error): void {
  const cause = error.cause as { name?: unknown; code?: unknown; status?: unknown } | undefined
  if (cause?.name !== 'AuthError' || typeof cause.code !== 'string') return
  if (typeof cause.status !== 'number' || cause.status >= 500) return
  error.statusCode = cause.status
  error.data = { code: cause.code }
  error.unhandled = false
}
