import type { ZodType } from 'zod'
import type { RateRule } from './rate-limit'

export type RouteMethod = 'GET' | 'POST' | 'PATCH' | 'DELETE'

/**
 * A route is data: built-in features register theirs the same way a later plugin would.
 * `auth` is enforced by the dispatcher before the handler runs (`fresh` also needs a recent login).
 */
export interface RouteDef<Context> {
  method: RouteMethod
  /** Relative to `basePath`; `:name` matches one segment. */
  path: string
  auth: 'none' | 'session' | 'fresh'
  /** One line for the generated OpenAPI document. */
  summary: string
  /** The JSON body the handler parses, described in the OpenAPI document. */
  body?: ZodType
  /** The query string the handler parses, described in the OpenAPI document. */
  query?: ZodType
  handler: (context: Context) => Promise<Response>
}

export type RouteMatch<Context> =
  | { kind: 'found'; route: RouteDef<Context>; params: Record<string, string> }
  | { kind: 'method'; allow: string[] }
  | { kind: 'none' }

function matchPath(pattern: string, path: string): Record<string, string> | null {
  const patternParts = pattern.split('/')
  const pathParts = path.split('/')
  if (patternParts.length !== pathParts.length) return null
  const params: Record<string, string> = {}
  for (let i = 0; i < patternParts.length; i++) {
    const expected = patternParts[i]!
    const actual = pathParts[i]!
    if (expected.startsWith(':')) {
      if (actual === '') return null
      try {
        params[expected.slice(1)] = decodeURIComponent(actual)
      } catch {
        return null
      }
    } else if (expected !== actual) {
      return null
    }
  }
  return params
}

export function matchRoute<Context>(
  routes: readonly RouteDef<Context>[],
  method: string,
  path: string,
): RouteMatch<Context> {
  const effective = method === 'HEAD' ? 'GET' : method
  const allow: string[] = []
  for (const route of routes) {
    const params = matchPath(route.path, path)
    if (!params) continue
    if (route.method === effective) return { kind: 'found', route, params }
    allow.push(route.method)
  }
  return allow.length > 0 ? { kind: 'method', allow } : { kind: 'none' }
}
