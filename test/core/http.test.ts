import { describe, expect, it } from 'vitest'
import { AuthError } from '../../src/core/errors'
import { clientIpFrom, jsonResponse, readJsonBody } from '../../src/core/http'

const post = (body: string | null, headers: Record<string, string> = {}) =>
  new Request('http://localhost/api/auth/x', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body,
  })

describe('jsonResponse', () => {
  it('serializes, never caches and keeps extra headers (including several Set-Cookie)', async () => {
    const response = jsonResponse(201, { ok: true }, [
      ['set-cookie', 'a=1'],
      ['set-cookie', 'b=2'],
    ])
    expect(response.status).toBe(201)
    expect(response.headers.get('cache-control')).toBe('no-store')
    expect(response.headers.get('content-type')).toBe('application/json')
    expect(response.headers.getSetCookie()).toEqual(['a=1', 'b=2'])
    expect(await response.json()).toEqual({ ok: true })
  })

  it('serializes null as a JSON body', async () => {
    expect(await jsonResponse(200, null).text()).toBe('null')
  })
})

describe('readJsonBody', () => {
  it('parses a JSON object', async () => {
    expect(await readJsonBody(post('{"a":1}'), 100)).toEqual({ a: 1 })
  })

  it('requires application/json (a form post cannot reach a handler)', async () => {
    const request = post('a=1', { 'content-type': 'application/x-www-form-urlencoded' })
    await expect(readJsonBody(request, 100)).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
  })

  it('accepts a charset parameter', async () => {
    const request = post('{"a":1}', { 'content-type': 'application/json; charset=utf-8' })
    expect(await readJsonBody(request, 100)).toEqual({ a: 1 })
  })

  it('rejects malformed JSON and non-object bodies', async () => {
    for (const text of ['{', '', 'null', '[1]', '"x"', '12']) {
      await expect(readJsonBody(post(text), 100)).rejects.toMatchObject({
        code: 'VALIDATION_ERROR',
      })
    }
  })

  it('refuses a declared length over the limit without reading', async () => {
    const request = post('{"a":1}', { 'content-length': '5000' })
    await expect(readJsonBody(request, 100)).rejects.toMatchObject({ code: 'PAYLOAD_TOO_LARGE' })
  })

  it('stops a chunked body that grows past the limit', async () => {
    const chunk = new TextEncoder().encode('x'.repeat(60))
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(chunk)
      },
    })
    const request = new Request('http://localhost/x', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: stream,
      duplex: 'half',
    } as RequestInit)
    const error = await readJsonBody(request, 100).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(AuthError)
    expect((error as AuthError).code).toBe('PAYLOAD_TOO_LARGE')
  })

  it('treats a missing body as invalid', async () => {
    await expect(readJsonBody(post(null), 100)).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
  })
})

describe('clientIpFrom', () => {
  const withHeader = (value: string) =>
    new Request('http://localhost/', { headers: { 'x-forwarded-for': value } })

  it('uses the socket address when no header is configured, ignoring forwarded headers', () => {
    expect(clientIpFrom(withHeader('6.6.6.6'), '10.0.0.1', undefined)).toBe('10.0.0.1')
  })

  it('falls back to "unknown" with no socket address either', () => {
    expect(clientIpFrom(withHeader('6.6.6.6'), undefined, undefined)).toBe('unknown')
  })

  it('counts trusted proxies from the right, so a client-supplied prefix cannot win', () => {
    const config = { name: 'x-forwarded-for', trustedProxies: 1 }
    expect(clientIpFrom(withHeader('6.6.6.6, 203.0.113.9'), '10.0.0.1', config)).toBe('203.0.113.9')
    const two = { name: 'x-forwarded-for', trustedProxies: 2 }
    expect(clientIpFrom(withHeader('6.6.6.6, 203.0.113.9, 10.1.1.1'), '10.0.0.1', two)).toBe(
      '203.0.113.9',
    )
  })

  it('uses the socket address when the header has fewer hops than trusted proxies', () => {
    const config = { name: 'x-forwarded-for', trustedProxies: 3 }
    expect(clientIpFrom(withHeader('203.0.113.9'), '10.0.0.1', config)).toBe('10.0.0.1')
  })

  it('uses the socket address when the header is absent', () => {
    const config = { name: 'x-forwarded-for', trustedProxies: 1 }
    expect(clientIpFrom(new Request('http://localhost/'), '10.0.0.1', config)).toBe('10.0.0.1')
  })
})
