import { z } from 'zod'
import { AuthError } from '../core/errors'
import type { Kv } from '../kv/types'
import { requestJson } from './http'
import type { Http } from './provider'

const jwksSchema = z.object({
  keys: z.array(z.object({ kty: z.string() }).catchall(z.unknown())).max(50),
})

export type Jwks = z.infer<typeof jwksSchema>

export interface JwksSource {
  /**
   * The provider's key set. Cached for `ttlSeconds`. `refresh` bypasses the cache (an unknown `kid`
   * means the provider rotated keys) but at most once per `cooldownSeconds` per URI, so a stream of
   * tokens with made-up key ids cannot turn this server into a request cannon.
   */
  get(uri: string, options?: { refresh?: boolean }): Promise<Jwks>
}

export function createJwksSource(options: {
  kv: Kv
  http: Http
  ttlSeconds?: number
  cooldownSeconds?: number
}): JwksSource {
  const ttlMs = (options.ttlSeconds ?? 3600) * 1000
  const cooldownMs = (options.cooldownSeconds ?? 60) * 1000
  const cacheKey = (uri: string) => `jwks:${uri}`

  async function cached(uri: string): Promise<Jwks | null> {
    const raw = await options.kv.get(cacheKey(uri))
    if (raw === null) return null
    const parsed = jwksSchema.safeParse(safeJson(raw))
    return parsed.success ? parsed.data : null
  }

  return {
    async get(uri, { refresh = false } = {}) {
      const existing = await cached(uri)
      if (existing && !refresh) return existing
      if (existing && !(await options.kv.setNx(`jwks-refresh:${uri}`, '1', cooldownMs))) {
        return existing
      }

      const { status, json } = await requestJson(options.http, uri, {
        headers: { accept: 'application/json' },
      })
      const parsed = jwksSchema.safeParse(json)
      if (status !== 200 || !parsed.success) throw new AuthError('PROVIDER_UNAVAILABLE')
      await options.kv.set(cacheKey(uri), JSON.stringify(parsed.data), ttlMs)
      return parsed.data
    },
  }
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}
