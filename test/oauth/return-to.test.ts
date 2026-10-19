import { describe, expect, it } from 'vitest'
import { sanitizeReturnTo } from '../../src/oauth/return-to'

describe('sanitizeReturnTo', () => {
  it.each(['/', '/dashboard', '/dashboard/abc-123', '/account?tab=security', '/a/b?x=1&y=2#frag'])(
    'keeps the relative path %s',
    (path) => {
      expect(sanitizeReturnTo(path)).toBe(path)
    },
  )

  it.each([
    ['protocol-relative', '//evil.com'],
    ['absolute https', 'https://evil.com'],
    ['absolute http with path', 'http://evil.com/x'],
    ['backslash trick', '/\\evil.com'],
    ['double backslash', '/\\\\evil.com'],
    ['tab inside', '/\t/evil.com'],
    ['newline inside', '/\n/evil.com'],
    ['carriage return', '/\r/evil.com'],
    ['null byte', '/a\u0000b'],
    ['javascript scheme', 'javascript:alert(1)'],
    ['data scheme', 'data:text/html,<script>1</script>'],
    ['no leading slash', 'dashboard'],
    ['empty', ''],
    ['whitespace before slash', ' /dashboard'],
    ['over-long', '/' + 'a'.repeat(3000)],
  ])('replaces %s with "/"', (_name, value) => {
    expect(sanitizeReturnTo(value)).toBe('/')
  })

  it('handles null and undefined', () => {
    expect(sanitizeReturnTo(null)).toBe('/')
    expect(sanitizeReturnTo(undefined)).toBe('/')
  })

  it('keeps percent-encoded slashes as plain path text (they are not decoded into //)', () => {
    expect(sanitizeReturnTo('/%2F%2Fevil.com')).toBe('/%2F%2Fevil.com')
  })
})
