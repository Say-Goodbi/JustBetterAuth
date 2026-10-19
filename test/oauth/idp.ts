import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose'
import { createMemoryKv } from '../../src/adapters/memory'
import { bytesToBase64Url, utf8 } from '../../src/crypto/encoding'
import { createJwksSource } from '../../src/oauth/jwks'
import { createFakeClock } from '../../src/testing'
import { makeProvider } from './fixtures'

type PrivateKey = Awaited<ReturnType<typeof generateKeyPair>>['privateKey']

export const ISSUER = 'https://idp.example'

/** A throwaway identity provider key set, serving JWKS through an injectable fetch. */
export async function makeIdp(alg = 'RS256') {
  const clock = createFakeClock(new Date('2026-03-01T12:00:00.000Z'))
  const keys: Array<{ kid: string; privateKey: PrivateKey; jwk: JWK }> = []
  const addKey = async (kid: string) => {
    const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true })
    keys.push({ kid, privateKey, jwk: { ...(await exportJWK(publicKey)), kid, alg, use: 'sig' } })
  }
  await addKey('key-1')

  const fetches: string[] = []
  let failing = false
  const http = (async (url: string | URL | Request) => {
    fetches.push(String(url))
    if (failing) return new Response('down', { status: 503 })
    return new Response(JSON.stringify({ keys: keys.map((k) => k.jwk) }), {
      headers: { 'content-type': 'application/json' },
    })
  }) as typeof fetch

  const kv = createMemoryKv()
  const jwks = createJwksSource({ kv, http })
  const provider = makeProvider()

  /** Signs a token with sensible defaults; override any claim, or pass `kid` / `alg` / `key`. */
  async function sign(
    claims: Record<string, unknown> = {},
    options: { kid?: string; alg?: string; key?: PrivateKey } = {},
  ) {
    const now = Math.floor(clock.now().getTime() / 1000)
    const signer = keys.find((k) => k.kid === (options.kid ?? 'key-1')) ?? keys[0]!
    const payload = {
      iss: ISSUER,
      sub: 'user-1',
      aud: 'client-1',
      iat: now,
      exp: now + 300,
      nonce: 'nonce-1',
      ...claims,
    }
    const jwt = new SignJWT(payload as never).setProtectedHeader({
      alg: options.alg ?? alg,
      kid: options.kid ?? signer.kid,
    })
    return jwt.sign(options.key ?? signer.privateKey)
  }

  return {
    clock,
    http,
    kv,
    jwks,
    provider,
    sign,
    addKey,
    fetches,
    setFailing: (value: boolean) => {
      failing = value
    },
    input: (idToken: string, extra: Record<string, unknown> = {}) => ({
      provider,
      idToken,
      nonce: 'nonce-1',
      jwks,
      clock: clock.now,
      ...extra,
    }),
  }
}

/** A token with `alg: none` and no signature. */
export function unsigned(payload: Record<string, unknown>): string {
  const part = (value: unknown) => bytesToBase64Url(utf8(JSON.stringify(value)))
  return `${part({ alg: 'none', typ: 'JWT' })}.${part(payload)}.`
}
