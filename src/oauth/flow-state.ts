import { z } from 'zod'
import { AuthError } from '../core/errors'
import { bytesToHex, utf8 } from '../crypto/encoding'
import { sha256, timingSafeEqual } from '../crypto/hash'
import { randomToken } from '../crypto/random'
import type { Kv } from '../kv/types'

/** Everything the callback needs to finish what `start` began. Lives only in the Kv. */
const flowSchema = z.object({
  provider: z.string(),
  verifier: z.string(),
  nonce: z.string().optional(),
  intent: z.enum(['login', 'link']),
  /** The signed-in user a `link` flow belongs to. */
  userId: z.string().optional(),
  /** Scopes requested at start time, on top of the provider's defaults. */
  scopes: z.array(z.string()),
  returnTo: z.string(),
  loginHint: z.string().optional(),
  /** SHA-256 (hex) of the value in the browser's flow cookie. */
  binding: z.string(),
  createdAt: z.number(),
})

export type Flow = z.infer<typeof flowSchema>
export type NewFlow = Omit<Flow, 'binding' | 'createdAt'>

export const FLOW_TTL_MS = 10 * 60 * 1000
const STATE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/

const key = (state: string) => `flow:${state}`
const bindingOf = async (token: string) => bytesToHex(await sha256(token))

/**
 * Stores a new flow under a fresh `state` and returns the state plus the secret for the browser's
 * flow cookie. The cookie is what ties the callback to the browser that started the flow: without
 * it, an attacker could feed a victim's browser a callback URL for the attacker's own account
 * (login CSRF).
 */
export async function createFlow(
  kv: Kv,
  flow: NewFlow,
  now: Date,
): Promise<{ state: string; bindingToken: string }> {
  const state = randomToken(32)
  const bindingToken = randomToken(32)
  const record: Flow = { ...flow, binding: await bindingOf(bindingToken), createdAt: now.getTime() }
  await kv.set(key(state), JSON.stringify(record), FLOW_TTL_MS)
  return { state, bindingToken }
}

/**
 * Reads and deletes the flow in one step (a `state` works once, whatever happens next), then
 * checks the browser binding. Unknown, expired, reused, malformed and wrong-browser all look
 * the same to the caller.
 */
export async function consumeFlow(
  kv: Kv,
  state: string | null,
  bindingToken: string | null,
): Promise<Flow> {
  const invalid = () => new AuthError('OAUTH_STATE_INVALID')
  if (!state || !STATE_PATTERN.test(state)) throw invalid()
  const raw = await kv.getDel(key(state))
  if (raw === null) throw invalid()
  let parsed: ReturnType<typeof flowSchema.safeParse>
  try {
    parsed = flowSchema.safeParse(JSON.parse(raw))
  } catch {
    throw invalid()
  }
  if (!parsed.success) throw invalid()
  if (!bindingToken) throw invalid()
  const presented = utf8(await bindingOf(bindingToken))
  if (!timingSafeEqual(presented, utf8(parsed.data.binding))) throw invalid()
  return parsed.data
}
