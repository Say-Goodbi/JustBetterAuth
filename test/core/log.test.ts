import { describe, expect, it } from 'vitest'
import { createLogger, redact, type LogLevel } from '../../src/core/log'

const JWT = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl'

describe('redact', () => {
  it('hides secret-looking keys at any depth, case-insensitively', () => {
    const out = redact({
      userId: 'u1',
      access_token: 'ya29.secret',
      nested: { Authorization: 'Bearer abc', deeper: [{ refreshToken: 'r', ok: 1 }] },
      password: 'hunter2',
      cookie: 'jba_session=abc',
      verifier: 'v',
      nonce: 'n',
      apiKey: 'k',
      client_secret: 's',
    })
    const json = JSON.stringify(out)
    for (const secret of [
      'ya29.secret',
      'Bearer abc',
      'hunter2',
      'jba_session=abc',
      '"v"',
      '"n"',
      '"k"',
      '"s"',
    ]) {
      expect(json).not.toContain(secret)
    }
    expect(out).toMatchObject({ userId: 'u1', nested: { deeper: [{ ok: 1 }] } })
  })

  it('treats code and state as secrets only when they are the whole key', () => {
    const out = redact({
      code: 'oauth-authorization-code',
      state: 'xyz',
      errorCode: 'NEEDS_REAUTH',
      statement: 'fine',
    })
    expect(out).toEqual({
      code: '[redacted]',
      state: '[redacted]',
      errorCode: 'NEEDS_REAUTH',
      statement: 'fine',
    })
  })

  it('scrubs JWT-looking strings wherever they appear', () => {
    const out = redact({ note: `provider said ${JWT} and more`, list: [JWT] })
    expect(JSON.stringify(out)).not.toContain('eyJ')
  })

  it('serializes errors without stack, summarizes bytes, survives cycles and deep nesting', () => {
    const cyclic: Record<string, unknown> = { name: 'x' }
    cyclic.self = cyclic
    const deep = { a: { b: { c: { d: { e: { f: { g: 1 } } } } } } }
    const out = redact({
      error: new Error(`boom ${JWT}`),
      bytes: new Uint8Array(32),
      cyclic,
      deep,
      when: new Date(0),
    }) as Record<string, any>
    expect(out.error).toEqual({ name: 'Error', message: 'boom [redacted]' })
    expect(out.bytes).toBe('[bytes:32]')
    expect(out.cyclic.self).toBe('[circular]')
    expect(JSON.stringify(out.deep)).toContain('[truncated]')
    expect(out.when).toBe('1970-01-01T00:00:00.000Z')
  })

  it('leaves primitives alone', () => {
    expect(redact(42)).toBe(42)
    expect(redact(null)).toBeNull()
    expect(redact(true)).toBe(true)
  })
})

describe('createLogger', () => {
  it('passes only redacted fields to the sink', () => {
    const lines: { level: LogLevel; event: string; fields: Record<string, unknown> }[] = []
    const logger = createLogger((level, event, fields) => lines.push({ level, event, fields }))
    logger.log('warn', 'refresh.failed', { accountId: 'a1', refresh_token: 'secret-refresh' })
    expect(lines).toEqual([
      {
        level: 'warn',
        event: 'refresh.failed',
        fields: { accountId: 'a1', refresh_token: '[redacted]' },
      },
    ])
  })

  it('is a no-op without a sink', () => {
    expect(() => createLogger(undefined).log('error', 'x', { a: 1 })).not.toThrow()
  })
})
