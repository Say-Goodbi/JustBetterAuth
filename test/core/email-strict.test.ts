import { describe, expect, it } from 'vitest'
import { normalizeEmail } from '../../src/core/email'
import { AuthError } from '../../src/core/errors'

// Final review, Important finding 5: printable ASCII is not enough. A mail library may split or
// reinterpret characters like , ; < > " ( ) \ and send the verification mail somewhere else.
describe('normalizeEmail: only RFC 5322 atext in the local part, hostname labels in the domain', () => {
  it.each([
    'a,b@example.com',
    'a;b@example.com',
    'x<y@example.com>',
    '<x@example.com>',
    'a"b@example.com',
    '"quoted"@example.com',
    'a\\b@example.com',
    'a(b)@example.com',
    'a[b]@example.com',
    'a:b@example.com',
    'a@b@example.com',
    '.a@example.com',
    'a.@example.com',
    'a..b@example.com',
    'a@-example.com',
    'a@example-.com',
    'a@exa_mple.com',
    'a@exa mple.com',
    'a@[127.0.0.1]',
    `a@${'x'.repeat(64)}.com`,
  ])('rejects %j', (value) => {
    expect(() => normalizeEmail(value)).toThrow(AuthError)
  })

  it.each([
    ['a.b+tag@example.co.uk', 'a.b+tag@example.co.uk'],
    ["o'brien@example.com", "o'brien@example.com"],
    ['user_name@sub-domain.example.com', 'user_name@sub-domain.example.com'],
    ['A!#$%&*/=?^_{|}~-z@Example.COM', 'a!#$%&*/=?^_{|}~-z@example.com'],
    ['1@2.io', '1@2.io'],
    [`a@${'x'.repeat(63)}.com`, `a@${'x'.repeat(63)}.com`],
  ])('accepts and canonicalizes %j', (input, expected) => {
    expect(normalizeEmail(input)).toBe(expected)
  })
})
