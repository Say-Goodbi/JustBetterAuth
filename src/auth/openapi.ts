import { z, type ZodType } from 'zod'
import type { ResolvedConfig } from '../core/config'
import type { AuthRoute } from './handler'

type JsonSchema = Record<string, unknown> & {
  properties?: Record<string, unknown>
  required?: string[]
}

/** What `auth.openapi()` returns: merge `paths` and `components` into the app's document. */
export interface OpenApiFragment {
  paths: Record<string, Record<string, unknown>>
  components: {
    securitySchemes: Record<string, Record<string, unknown>>
    schemas: Record<string, unknown>
  }
}

function jsonSchema(schema: ZodType): JsonSchema {
  const { $schema: _, ...rest } = z.toJSONSchema(schema, {
    io: 'input',
    unrepresentable: 'any',
  }) as JsonSchema
  return rest
}

const errorRef = { $ref: '#/components/schemas/AuthError' }

function operation(route: AuthRoute): Record<string, unknown> {
  const parameters: Array<Record<string, unknown>> = []
  for (const part of route.path.split('/')) {
    if (part.startsWith(':'))
      parameters.push({
        name: part.slice(1),
        in: 'path',
        required: true,
        schema: { type: 'string' },
      })
  }
  if (route.query) {
    const query = jsonSchema(route.query)
    for (const [name, schema] of Object.entries(query.properties ?? {}))
      parameters.push({
        name,
        in: 'query',
        required: query.required?.includes(name) ?? false,
        schema,
      })
  }
  const redirects = route.path.startsWith('/oauth/')
  return {
    summary: route.summary,
    ...(route.auth === 'fresh'
      ? { description: 'Needs a recent sign-in: answers 401 REAUTH_REQUIRED otherwise.' }
      : {}),
    tags: ['auth'],
    security: route.auth === 'none' ? [] : [{ sessionCookie: [] }],
    ...(parameters.length > 0 ? { parameters } : {}),
    ...(route.body
      ? {
          requestBody: {
            required: true,
            content: { 'application/json': { schema: jsonSchema(route.body) } },
          },
        }
      : {}),
    responses: {
      ...(redirects ? { '302': { description: 'Redirect' } } : { '200': { description: 'OK' } }),
      default: { description: 'Error', content: { 'application/json': { schema: errorRef } } },
    },
  }
}

/** The OpenAPI 3.1 paths of the enabled routes, mounted under `basePath`. */
export function buildOpenApi(
  config: ResolvedConfig,
  routes: readonly AuthRoute[],
): OpenApiFragment {
  const paths: OpenApiFragment['paths'] = {}
  for (const route of routes) {
    const path = config.basePath + route.path.replace(/:([A-Za-z]+)/g, '{$1}')
    paths[path] = { ...paths[path], [route.method.toLowerCase()]: operation(route) }
  }
  return {
    paths,
    components: {
      securitySchemes: {
        sessionCookie: { type: 'apiKey', in: 'cookie', name: config.session.cookieName },
      },
      schemas: {
        AuthError: {
          type: 'object',
          required: ['error'],
          properties: {
            error: {
              type: 'object',
              required: ['code', 'message'],
              properties: { code: { type: 'string' }, message: { type: 'string' }, details: {} },
            },
          },
        },
      },
    },
  }
}
