import { describe, expect, it } from 'vitest'
import { AuthError, errorResponse, isAuthError, toAuthError } from '../../src/core/errors'
import { normalizeEmail } from '../../src/core/email'

describe('AuthError', () => {
  it('carries a stable code, a mapped status and a default message', () => {
    const error = new AuthError('RATE_LIMITED')
    expect(error.code).toBe('RATE_LIMITED')
    expect(error.status).toBe(429)
    expect(error.message).toMatch(/too many/i)
    expect(isAuthError(error)).toBe(true)
  })

  it('turns unknown errors into a generic INTERNAL error without leaking the message', () => {
    const wrapped = toAuthError(new Error('connection string postgres://user:secret@host'))
    expect(wrapped.code).toBe('INTERNAL')
    expect(wrapped.message).not.toContain('secret')
  })

  it('renders the error envelope and Retry-After for rate limits', async () => {
    const response = errorResponse(
      new AuthError('RATE_LIMITED', undefined, { retryAfterSeconds: 12.3 }),
    )
    expect(response.status).toBe(429)
    expect(response.headers.get('retry-after')).toBe('13')
    expect(response.headers.get('cache-control')).toBe('no-store')
    const body = (await response.json()) as { error: { code: string; details: unknown } }
    expect(body.error.code).toBe('RATE_LIMITED')
    expect(body.error.details).toEqual({ retryAfterSeconds: 12.3 })
  })
})

describe('normalizeEmail', () => {
  it('trims and lower-cases', () => {
    expect(normalizeEmail('  Alice@Example.COM ')).toBe('alice@example.com')
  })

  it('keeps plus addressing', () => {
    expect(normalizeEmail('a+tag@example.com')).toBe('a+tag@example.com')
  })

  it('folds fullwidth characters to ASCII (NFKC)', () => {
    expect(normalizeEmail('ａ＠example.com')).toBe('a@example.com')
  })

  it('rejects look-alike letters from other scripts (homoglyphs)', () => {
    expect(() => normalizeEmail('аdmin@example.com')).toThrow(AuthError) // Cyrillic а
    expect(() => normalizeEmail('admin@exаmple.com')).toThrow(AuthError)
  })

  it.each([
    '',
    'no-at-sign.example.com',
    'two@@example.com',
    'a@b@example.com',
    'a b@example.com',
    'a\n@example.com',
    '@example.com',
    'a@',
    'a@localhost',
    'a@.example.com',
    'a@example..com',
    `${'x'.repeat(65)}@example.com`,
    `a@${'x'.repeat(250)}.com`,
  ])('rejects %j', (value) => {
    expect(() => normalizeEmail(value)).toThrow(AuthError)
  })
})
