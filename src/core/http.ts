import { AuthError } from './errors'

export interface IpHeaderConfig {
  /** Header that the trusted proxies append to, e.g. `x-forwarded-for`. */
  name: string
  /** How many proxy hops in front of the app you control. Counted from the right. */
  trustedProxies: number
}

/** JSON response that is never cached. `headers` is a list so several Set-Cookie can be sent. */
export function jsonResponse(
  status: number,
  body: unknown,
  headers: Array<[string, string]> = [],
): Response {
  const response = new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  })
  for (const [name, value] of headers) response.headers.append(name, value)
  return response
}

/**
 * Reads a JSON object body of at most `maxBytes`. Requires `Content-Type: application/json`, so
 * an HTML form on another site cannot reach a handler even if the Origin check were bypassed.
 */
export async function readJsonBody(request: Request, maxBytes: number): Promise<unknown> {
  const invalid = () => new AuthError('VALIDATION_ERROR', 'The request body must be a JSON object.')
  const contentType = request.headers.get('content-type') ?? ''
  if (contentType.split(';')[0]!.trim().toLowerCase() !== 'application/json') throw invalid()

  const tooLarge = () => new AuthError('PAYLOAD_TOO_LARGE')
  const declared = Number(request.headers.get('content-length'))
  if (Number.isFinite(declared) && declared > maxBytes) throw tooLarge()
  if (!request.body) throw invalid()

  const reader = request.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined)
      throw tooLarge()
    }
    chunks.push(value)
  }

  const bytes = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.byteLength
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  } catch {
    throw invalid()
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw invalid()
  return parsed
}

/**
 * The client address used for rate limits and session metadata. Forwarded headers are ignored
 * unless the app opted in with `ipHeader` and said how many proxies it trusts: an attacker can
 * write anything at the left of `x-forwarded-for`, so the entry counted from the right is used.
 */
export function clientIpFrom(
  request: Request,
  socketIp: string | undefined,
  ipHeader: IpHeaderConfig | undefined,
): string {
  if (ipHeader) {
    const hops = (request.headers.get(ipHeader.name) ?? '')
      .split(',')
      .map((hop) => hop.trim())
      .filter((hop) => hop.length > 0)
    const chosen = hops[hops.length - ipHeader.trustedProxies]
    if (ipHeader.trustedProxies >= 1 && chosen) return chosen
  }
  return socketIp ?? 'unknown'
}
