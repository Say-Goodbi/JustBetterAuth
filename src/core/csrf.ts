import { AuthError } from './errors'

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

/**
 * Origin check for state-changing requests. No configuration switch.
 * - `Origin` present: must equal one of the trusted origins exactly (`"null"` never matches).
 * - `Origin` absent: allowed only when the browser says `Sec-Fetch-Site: same-origin`.
 * - Otherwise rejected, so a request from a non-browser client must send a trusted Origin.
 */
export function assertSameOrigin(request: Request, trustedOrigins: readonly string[]): void {
  if (SAFE_METHODS.has(request.method.toUpperCase())) return

  const origin = request.headers.get('origin')
  if (origin !== null) {
    if (trustedOrigins.includes(origin)) return
    throw new AuthError('CSRF_ORIGIN_MISMATCH')
  }
  if (request.headers.get('sec-fetch-site') === 'same-origin') return
  throw new AuthError('CSRF_ORIGIN_MISMATCH')
}
