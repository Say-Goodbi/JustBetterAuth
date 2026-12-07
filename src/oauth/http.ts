import { AuthError } from '../core/errors'
import type { Http } from './provider'

export const DEFAULT_TIMEOUT_MS = 10_000
const DEFAULT_MAX_BYTES = 1024 * 1024
// The timeout configured for an auth instance's `fetch` (`http.timeoutMs`), so every provider call
// made with it (token, JWKS, userinfo, revoke; built-in or custom provider) uses the same one.
const timeouts = new WeakMap<Http, number>()

/** A `fetch` that calls `http` and makes `request` use `timeoutMs` for it. */
export function withTimeout(http: Http, timeoutMs: number): Http {
  const wrapped: Http = (input, init) => http(input, init)
  timeouts.set(wrapped, timeoutMs)
  return wrapped
}

export interface HttpResult {
  status: number
  text: string
}

/**
 * One outbound request to a provider: no redirects (a provider that redirects a token request is
 * misconfigured or hostile), a timeout, and a size cap on the body. A transport failure is
 * PROVIDER_UNAVAILABLE and never includes the request, so no secret can leak through it.
 */
export async function request(
  http: Http,
  url: string,
  init: RequestInit = {},
  limits: { timeoutMs?: number; maxBytes?: number } = {},
): Promise<HttpResult> {
  const maxBytes = limits.maxBytes ?? DEFAULT_MAX_BYTES
  const controller = new AbortController()
  let timer: ReturnType<typeof setTimeout> | undefined
  // The deadline is enforced here, not only through the abort signal: a custom `fetch` (a retry
  // wrapper, a test double) may ignore the signal, and a stalled provider must not hold a worker.
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort()
      reject(new AuthError('PROVIDER_UNAVAILABLE'))
    }, limits.timeoutMs ?? timeouts.get(http) ?? DEFAULT_TIMEOUT_MS)
  })

  const work = async (): Promise<HttpResult> => {
    let response: Response
    try {
      response = await http(url, { ...init, redirect: 'error', signal: controller.signal })
    } catch {
      throw new AuthError('PROVIDER_UNAVAILABLE')
    }

    const declared = Number(response.headers.get('content-length'))
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => undefined)
      throw new AuthError('PROVIDER_UNAVAILABLE')
    }
    if (!response.body) return { status: response.status, text: '' }

    const reader = response.body.getReader()
    const chunks: Uint8Array[] = []
    let total = 0
    try {
      for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        total += value.byteLength
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined)
          throw new AuthError('PROVIDER_UNAVAILABLE')
        }
        chunks.push(value)
      }
    } catch (error) {
      if (error instanceof AuthError) throw error
      throw new AuthError('PROVIDER_UNAVAILABLE')
    }
    const bytes = new Uint8Array(total)
    let offset = 0
    for (const chunk of chunks) {
      bytes.set(chunk, offset)
      offset += chunk.byteLength
    }
    return { status: response.status, text: new TextDecoder().decode(bytes) }
  }

  try {
    return await Promise.race([work(), deadline])
  } finally {
    clearTimeout(timer)
  }
}

/** `request` plus JSON parsing; a body that is not JSON is `undefined`, not an exception. */
export async function requestJson(
  http: Http,
  url: string,
  init?: RequestInit,
  limits?: { timeoutMs?: number; maxBytes?: number },
): Promise<{ status: number; json: unknown }> {
  const { status, text } = await request(http, url, init, limits)
  try {
    return { status, json: JSON.parse(text) as unknown }
  } catch {
    return { status, json: undefined }
  }
}
