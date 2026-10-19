import { afterEach, describe, expect, it, vi } from 'vitest'
import { consoleSink, createLogger, redact } from '../../src/core/log'

// Final review, Important finding 6 (plus two logging-must-not-break-auth minors it implies).
describe('redact: secrets inside plain strings', () => {
  it('scrubs query-style secrets from a logged URL or message but keeps harmless parameters', () => {
    const out = redact('GET /cb?code=abc123&state=xyz789&foo=bar') as string
    expect(out).not.toContain('abc123')
    expect(out).not.toContain('xyz789')
    expect(out).toContain('foo=bar')
  })

  it('scrubs token parameters and Bearer credentials', () => {
    const out = redact({
      message: 'refresh failed refresh_token=r-123 access_token=a-456 id_token=i-789',
      header: 'Authorization failed for Bearer abc.def-ghi_123',
    }) as Record<string, string>
    const json = JSON.stringify(out)
    for (const secret of ['r-123', 'a-456', 'i-789', 'abc.def-ghi_123']) {
      expect(json).not.toContain(secret)
    }
  })

  it('does not over-scrub words that merely end in "code" or "state"', () => {
    expect(redact('encode=1 postcode=75001 estate=big status=ok')).toBe(
      'encode=1 postcode=75001 estate=big status=ok',
    )
  })
})

describe('redact: more secret key names', () => {
  it('hides the plaintext of sealed values and the names of vault columns', () => {
    const out = redact({
      userId: 'u1',
      plaintext: 'p',
      access: 'a',
      refresh: 'r',
      totp: 't',
      backup: 'b',
      credential: 'c',
      jwt: 'j',
    }) as Record<string, string>
    expect(out.userId).toBe('u1')
    for (const key of ['plaintext', 'access', 'refresh', 'totp', 'backup', 'credential', 'jwt']) {
      expect(out[key]).toBe('[redacted]')
    }
  })
})

describe('redact: structure', () => {
  it('logs an object referenced twice (not circular) in full both times', () => {
    const shared = { a: 1 }
    expect(redact({ x: shared, y: shared })).toEqual({ x: { a: 1 }, y: { a: 1 } })
  })

  it('still detects a real cycle', () => {
    const node: Record<string, unknown> = { name: 'n' }
    node.self = node
    expect(redact(node)).toEqual({ name: 'n', self: '[circular]' })
  })

  it('turns BigInt into a string so JSON.stringify cannot throw', () => {
    expect(redact({ n: 123n })).toEqual({ n: '123' })
  })
})

describe('logger: logging must never break the caller', () => {
  afterEach(() => vi.restoreAllMocks())

  it('swallows an error thrown by the sink', () => {
    const logger = createLogger(() => {
      throw new Error('sink is down')
    })
    expect(() => logger.log('error', 'x', { a: 1 })).not.toThrow()
  })

  it('consoleSink keeps its own level and event, and survives BigInt fields', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {})
    createLogger(consoleSink).log('error', 'real.event', {
      level: 'fake',
      event: 'fake.event',
      big: 10n,
    })
    expect(spy).toHaveBeenCalledOnce()
    const line = JSON.parse(spy.mock.calls[0]![0] as string) as Record<string, unknown>
    expect(line).toMatchObject({ level: 'error', event: 'real.event', big: '10' })
  })
})
