import { describe, expect, it } from 'vitest'
import { matchRoute, type RouteDef } from '../../src/core/router'

const handler = async () => new Response(null)
const route = (method: RouteDef<unknown>['method'], path: string): RouteDef<unknown> => ({
  method,
  summary: path,
  path,
  auth: 'none',
  handler,
})
const routes = [
  route('POST', '/sign-in/email'),
  route('GET', '/session'),
  route('DELETE', '/sessions/:id'),
  route('GET', '/sessions'),
  route('PATCH', '/accounts/:id'),
  route('DELETE', '/accounts/:id'),
]

describe('matchRoute', () => {
  it('matches method and exact path', () => {
    const result = matchRoute(routes, 'POST', '/sign-in/email')
    expect(result).toMatchObject({ kind: 'found', params: {} })
  })

  it('extracts and decodes path parameters', () => {
    const result = matchRoute(routes, 'DELETE', '/sessions/a%20b')
    expect(result).toMatchObject({ kind: 'found', params: { id: 'a b' } })
  })

  it('does not let a parameter span segments', () => {
    expect(matchRoute(routes, 'DELETE', '/sessions/a/b')).toEqual({ kind: 'none' })
  })

  it('reports the allowed methods for a known path with another method', () => {
    expect(matchRoute(routes, 'POST', '/accounts/7')).toEqual({
      kind: 'method',
      allow: ['PATCH', 'DELETE'],
    })
  })

  it('answers 404 for unknown paths, trailing slashes and empty parameters', () => {
    expect(matchRoute(routes, 'GET', '/nope')).toEqual({ kind: 'none' })
    expect(matchRoute(routes, 'GET', '/session/')).toEqual({ kind: 'none' })
    expect(matchRoute(routes, 'DELETE', '/sessions/')).toEqual({ kind: 'none' })
  })

  it('treats a malformed percent escape as no match, not a crash', () => {
    expect(matchRoute(routes, 'DELETE', '/sessions/%E0%A4%A')).toEqual({ kind: 'none' })
  })

  it('maps HEAD onto GET routes', () => {
    expect(matchRoute(routes, 'HEAD', '/session')).toMatchObject({ kind: 'found' })
  })
})
