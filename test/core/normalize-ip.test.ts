import { describe, expect, it } from 'vitest'
import { normalizeIp } from '../../src/core/rate-limit'

describe('normalizeIp', () => {
  it('accepts bare addresses', () => {
    expect(normalizeIp('203.0.113.9')).toBe('203.0.113.9')
    expect(normalizeIp(' 2001:DB8::1 ')).toBe('2001:db8::1')
    expect(normalizeIp('::ffff:1.2.3.4')).toBe('::ffff:1.2.3.4')
  })

  it('rejects anything that an inet column would refuse', () => {
    for (const bad of [
      'unknown',
      '',
      '1.2.3.4:5555',
      '[::1]',
      'fe80::1%eth0',
      '1.2.3',
      '1.2.3.999',
      '::g',
    ]) {
      expect(normalizeIp(bad), bad).toBeNull()
    }
  })
})
