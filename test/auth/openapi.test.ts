import { describe, expect, it } from 'vitest'
import { builtInRoutes } from '../../src/auth/routes'
import { resolveConfig } from '../../src/core/config'
import { ORIGIN, setup } from './helpers'

const base = {
  baseUrl: ORIGIN,
  vault: { keys: { 1: Buffer.alloc(32, 1).toString('base64') }, activeKeyVersion: 1 },
}

type Operation = {
  summary?: string
  security?: unknown[]
  parameters?: Array<{ name: string; in: string; required?: boolean }>
  requestBody?: { content: { 'application/json': { schema: { properties?: object } } } }
  responses: Record<string, unknown>
}

describe('auth.openapi()', () => {
  it('lists every enabled route under the base path, with OpenAPI path parameters', () => {
    const { auth } = setup()
    const { paths } = auth.openapi()
    expect(Object.keys(paths)).toContain('/api/auth/sign-up/email')
    const start = (paths['/api/auth/oauth/{provider}/start'] as Record<string, Operation>).get!
    expect(start.parameters).toContainEqual(
      expect.objectContaining({ name: 'provider', in: 'path', required: true }),
    )
    const count = Object.values(paths).reduce((n, item) => n + Object.keys(item).length, 0)
    expect(count).toBe(
      builtInRoutes(resolveConfig(base)).length,
    )
  })

  it('describes request bodies from the schemas the routes parse', () => {
    const { paths } = setup().auth.openapi()
    const signUp = (paths['/api/auth/sign-up/email'] as Record<string, Operation>).post!
    const schema = signUp.requestBody!.content['application/json'].schema
    expect(Object.keys(schema.properties!)).toEqual(expect.arrayContaining(['email', 'password']))
  })

  it('marks session routes with the cookie scheme and leaves public routes open', () => {
    const { paths, components } = setup().auth.openapi()
    const sessions = (paths['/api/auth/sessions'] as Record<string, Operation>).get!
    const signIn = (paths['/api/auth/sign-in/email'] as Record<string, Operation>).post!
    expect(sessions.security).toEqual([{ sessionCookie: [] }])
    expect(signIn.security).toEqual([])
    expect(components.securitySchemes.sessionCookie).toMatchObject({ type: 'apiKey', in: 'cookie' })
  })

  it('every route that reads a body declares its schema, and every route has a summary', () => {
    for (const route of builtInRoutes(resolveConfig({ ...base, native: { enabled: true } }))) {
      expect(route.summary, `${route.method} ${route.path}`).toBeTruthy()
      if (route.handler.toString().includes('readBody()'))
        expect(route.body, `${route.method} ${route.path}`).toBeDefined()
    }
  })

  it('leaves out the features that are turned off', () => {
    const { paths } = setup({ emailPassword: { enabled: false } }).auth.openapi()
    expect(Object.keys(paths)).not.toContain('/api/auth/sign-up/email')
    expect(Object.keys(paths)).toContain('/api/auth/session')
  })
})
