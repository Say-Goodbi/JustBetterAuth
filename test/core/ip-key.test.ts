import { describe, expect, it } from 'vitest'
import { ipKey } from '../../src/core/rate-limit'

// Final review, Important findings 1 and 2: every spelling of one client must share one bucket,
// and input that is not an IP address must not mint new buckets.
describe('ipKey: IPv4-mapped IPv6', () => {
  it('unwraps every spelling of one mapped address to the same IPv4 key', () => {
    for (const spelling of [
      '::ffff:1.2.3.4',
      '::ffff:102:304',
      '0:0:0:0:0:ffff:1.2.3.4',
      '0000:0000:0000:0000:0000:ffff:0102:0304',
      '::FFFF:0102:0304',
    ]) {
      expect(ipKey(spelling)).toBe('1.2.3.4')
    }
  })

  it('does not collapse hex-mapped clients into the loopback bucket', () => {
    expect(ipKey('::ffff:102:304')).not.toBe(ipKey('::1'))
    expect(ipKey('::ffff:102:304')).not.toBe(ipKey('::ffff:506:708'))
  })
})

describe('ipKey: ports, brackets and garbage', () => {
  it('ignores a port suffix instead of minting a bucket per port', () => {
    expect(ipKey('1.2.3.4:5678')).toBe('1.2.3.4')
    expect(ipKey('1.2.3.4:1')).toBe(ipKey('1.2.3.4:65535'))
  })

  it('unwraps bracketed IPv6, with or without a port', () => {
    expect(ipKey('[2001:db8::1]')).toBe(ipKey('2001:db8::1'))
    expect(ipKey('[2001:db8::1]:443')).toBe(ipKey('2001:db8::1'))
  })

  it.each([
    '',
    'unknown',
    '999.1.1.1',
    '01.2.3.4',
    '1.2.3',
    '1.2.3.4.5',
    '1::2::3',
    '2001:db8:::1',
    '12345::1',
    '1:2:3:4:5:6:7:8:9',
    '1:2:3:4:5:6:7',
    'a b',
    '<script>',
  ])('puts unparseable input %j in one shared "invalid" bucket', (value) => {
    expect(ipKey(value)).toBe('invalid')
  })
})
