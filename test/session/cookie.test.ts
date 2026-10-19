import { describe, expect, it } from 'vitest'
import { readCookie, serializeClearCookie, serializeSessionCookie } from '../../src/session/cookie'

describe('serializeSessionCookie', () => {
  it('sets HttpOnly, SameSite=Lax, Path and Max-Age; Secure only when asked', () => {
    const plain = serializeSessionCookie('jba_session', 'abc_DEF-123', 3600, { secure: false })
    expect(plain).toBe('jba_session=abc_DEF-123; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600')
    const secure = serializeSessionCookie('__Host-jba_session', 'abc', 10.9, { secure: true })
    expect(secure).toBe(
      '__Host-jba_session=abc; Path=/; HttpOnly; SameSite=Lax; Max-Age=10; Secure',
    )
  })

  it('refuses a token that could break out of the header', () => {
    for (const bad of ['a;b', 'a b', 'a\r\nSet-Cookie: x=y', 'a=b', '']) {
      expect(() => serializeSessionCookie('c', bad, 1, { secure: false })).toThrow(TypeError)
    }
  })

  it('clears with Max-Age=0 and an epoch Expires', () => {
    const cleared = serializeClearCookie('jba_session', { secure: true })
    expect(cleared).toContain('Max-Age=0')
    expect(cleared).toContain('Expires=Thu, 01 Jan 1970 00:00:00 GMT')
    expect(cleared.endsWith('Secure')).toBe(true)
  })
})

describe('readCookie', () => {
  it('reads a cookie among others, tolerating whitespace', () => {
    expect(readCookie('a=1;  jba_session=tok ; b=2', 'jba_session')).toBe('tok')
  })

  it('keeps "=" inside values and strips surrounding quotes', () => {
    expect(readCookie('s=abc==', 's')).toBe('abc==')
    expect(readCookie('s="quoted"', 's')).toBe('quoted')
  })

  it('returns null for missing, empty, null or malformed input', () => {
    expect(readCookie(null, 's')).toBeNull()
    expect(readCookie('', 's')).toBeNull()
    expect(readCookie('s=', 's')).toBeNull()
    expect(readCookie('s', 's')).toBeNull()
    expect(readCookie('other=1', 's')).toBeNull()
    expect(readCookie(';;; =; s', 's')).toBeNull()
  })

  it('does not match a cookie whose name merely contains the wanted name', () => {
    expect(readCookie('xjba_session=1; jba_session_2=2', 'jba_session')).toBeNull()
  })

  it('ignores duplicates with the same value but refuses conflicting ones (cookie tossing)', () => {
    expect(readCookie('s=same; s=same', 's')).toBe('same')
    expect(readCookie('s=attacker; s=victim', 's')).toBeNull()
  })

  it('treats the name as literal text, not a pattern', () => {
    expect(readCookie('a.c=1', 'a.c')).toBe('1')
    expect(readCookie('abc=1', 'a.c')).toBeNull()
  })
})
