import { describe, expect, it } from 'vitest'
import { assertSameOrigin } from '../../src/core/csrf'
import { AuthError } from '../../src/core/errors'

const trusted = ['https://dash.example.com', 'https://admin.example.com']
const req = (method: string, headers: Record<string, string> = {}) =>
  new Request('https://dash.example.com/api/auth/sign-out', { method, headers })

describe('assertSameOrigin', () => {
  it.each(['GET', 'HEAD', 'OPTIONS'])('lets %s through without any header', (method) => {
    expect(() => assertSameOrigin(req(method), trusted)).not.toThrow()
  })

  it('accepts a trusted Origin on POST/PATCH/DELETE', () => {
    for (const method of ['POST', 'PATCH', 'DELETE', 'PUT']) {
      expect(() =>
        assertSameOrigin(req(method, { origin: 'https://admin.example.com' }), trusted),
      ).not.toThrow()
    }
  })

  it.each([
    ['a foreign origin', 'https://evil.example.com'],
    ['the literal "null" origin', 'null'],
    ['a look-alike prefix', 'https://dash.example.com.evil.com'],
    ['a different scheme', 'http://dash.example.com'],
    ['a different port', 'https://dash.example.com:8443'],
    ['a trailing slash', 'https://dash.example.com/'],
  ])('rejects %s', (_name, origin) => {
    expect(() => assertSameOrigin(req('POST', { origin }), trusted)).toThrow(AuthError)
  })

  it('falls back to Sec-Fetch-Site only when Origin is absent', () => {
    expect(() =>
      assertSameOrigin(req('POST', { 'sec-fetch-site': 'same-origin' }), trusted),
    ).not.toThrow()
    expect(() =>
      assertSameOrigin(req('POST', { 'sec-fetch-site': 'cross-site' }), trusted),
    ).toThrow(AuthError)
    expect(() => assertSameOrigin(req('POST', { 'sec-fetch-site': 'same-site' }), trusted)).toThrow(
      AuthError,
    )
    // a foreign Origin is not rescued by a same-origin Sec-Fetch-Site
    expect(() =>
      assertSameOrigin(
        req('POST', { origin: 'https://evil.com', 'sec-fetch-site': 'same-origin' }),
        trusted,
      ),
    ).toThrow(AuthError)
  })

  it('rejects a POST with no origin information at all', () => {
    const error = (() => {
      try {
        assertSameOrigin(req('POST'), trusted)
      } catch (e) {
        return e as AuthError
      }
    })()
    expect(error?.code).toBe('CSRF_ORIGIN_MISMATCH')
    expect(error?.status).toBe(403)
  })
})
