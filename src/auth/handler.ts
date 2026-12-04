import { assertSameOrigin } from '../core/csrf'
import { AuthError, errorResponse } from '../core/errors'
import { clientIpFrom, readJsonBody } from '../core/http'
import { normalizeIp } from '../core/rate-limit'
import { matchRoute, type RouteDef } from '../core/router'
import { StorageError } from '../storage/types'
import { isNativeRequest, resolveSession } from './session-state'
import type { Deps, RouteContext } from './types'

const MAX_BODY_BYTES = 16 * 1024
const MAX_USER_AGENT = 256
/** Headers that reverse proxies add; their presence means the socket address is a proxy's. */
const PROXY_HEADERS = ['x-forwarded-for', 'forwarded', 'x-real-ip']

export type AuthRoute = RouteDef<RouteContext>

function toError(error: unknown, deps: Deps): AuthError {
  if (error instanceof AuthError) return error
  if (error instanceof StorageError && error.code === 'invalid') {
    return new AuthError('VALIDATION_ERROR') // a value the database refused, e.g. a NUL character
  }
  deps.logger.log('error', 'handler.failed', {
    name: error instanceof Error ? error.name : typeof error,
    message: error instanceof Error ? error.message : undefined,
  })
  return new AuthError('INTERNAL')
}

/** Turns a list of routes into `Request -> Response`. Never throws. */
export function createHandler(deps: Deps, routes: readonly AuthRoute[]) {
  const { basePath, trustedOrigins, ipHeader } = deps.config

  let warnedIp = false
  let warnedProxy = false

  return async function handle(request: Request, socket: { ip?: string } = {}): Promise<Response> {
    try {
      const url = new URL(request.url)
      if (!url.pathname.startsWith(`${basePath}/`)) throw new AuthError('NOT_FOUND')

      const match = matchRoute(
        routes,
        request.method.toUpperCase(),
        url.pathname.slice(basePath.length),
      )
      if (match.kind === 'none') throw new AuthError('NOT_FOUND')
      if (match.kind === 'method') {
        const response = errorResponse(new AuthError('METHOD_NOT_ALLOWED'))
        response.headers.set('allow', match.allow.join(', '))
        return response
      }

      // A bearer request uses no cookie, so another site cannot ride on it.
      if (!isNativeRequest(deps, request.headers)) assertSameOrigin(request, trustedOrigins)

      const state = await resolveSession(deps, request.headers)
      const { route } = match
      if (route.auth !== 'none') {
        if (!state) throw new AuthError('UNAUTHENTICATED')
        if (route.auth === 'fresh' && !deps.sessions.isFresh(state.session)) {
          throw new AuthError('REAUTH_REQUIRED')
        }
      }

      const ip = clientIpFrom(request, socket.ip, ipHeader)
      if (!ipHeader && !warnedProxy) {
        // A proxy header with no `ipHeader` configured: the socket address is most likely the
        // proxy's, so every client shares one rate-limit bucket and one attacker can block sign-in
        // for everybody. Only a warning: the header itself is never trusted (anyone can send one).
        const header = PROXY_HEADERS.find((name) => request.headers.has(name))
        if (header) {
          warnedProxy = true
          deps.logger.log('warn', 'client_ip.proxy_header_ignored', {
            header,
            hint: 'behind a proxy, set ipHeader: { name, trustedProxies } in createAuth',
          })
        }
      }
      if (!warnedIp && normalizeIp(ip) === null) {
        warnedIp = true
        deps.logger.log('warn', 'client_ip.unavailable', {
          hint: 'pass the socket address as handler(request, { ip }) or configure ipHeader',
        })
      }

      const context: RouteContext = {
        request,
        url,
        params: match.params,
        ip,
        userAgent: cleanUserAgent(request.headers.get('user-agent')),
        deps,
        state,
        readBody: () => readJsonBody(request, MAX_BODY_BYTES),
      }
      return await route.handler(context)
    } catch (error) {
      return errorResponse(toError(error, deps))
    }
  }
}

/** Header text for the session list: bounded, and without NUL (a database would refuse it). */
function cleanUserAgent(value: string | null): string | null {
  if (!value) return null
  // eslint-disable-next-line no-control-regex
  const cleaned = value.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, MAX_USER_AGENT)
  return cleaned === '' ? null : cleaned
}
