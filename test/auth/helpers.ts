import { expect, vi } from 'vitest'
import { createAuth } from '../../src/auth/create-auth'
import type { AuthOptions, EmailMessage } from '../../src/auth/types'
import type { VaultConfig } from '../../src/vault/seal'
import { bytesToBase64 } from '../../src/crypto/encoding'
import { randomBytes } from '../../src/crypto/random'
import type { PasswordHasher } from '../../src/password/hasher'
import { createMemoryKv, createMemoryStorage } from '../../src/adapters/memory'
import { createFakeClock } from '../../src/testing'

export const ORIGIN = 'http://localhost:8080'
export const GOOD_PASSWORD = 'correct horse battery'

/** Instant hasher that still counts its work, so tests can assert "same work for unknown users". */
export function createFakeHasher() {
  const calls = { hash: 0, verify: 0 }
  const hasher: PasswordHasher = {
    async hash(password) {
      calls.hash++
      return `fake$${password}`
    },
    async verify(hash, password) {
      calls.verify++
      return hash === `fake$${password}` || hash === `old$${password}`
    },
    needsRehash: (hash) => hash.startsWith('old$'),
  }
  return { hasher, calls }
}

export function setup(overrides: Partial<AuthOptions> = {}) {
  const { emailPassword: emailPasswordOverrides, ...otherOverrides } = overrides
  const baseUrl = overrides.baseUrl ?? ORIGIN
  const storage = createMemoryStorage()
  const clock = createFakeClock()
  const kv = createMemoryKv({ now: clock.now })
  const { hasher, calls } = createFakeHasher()
  const mails: EmailMessage[] = []
  const logs: Array<{ level: string; event: string; fields: Record<string, unknown> }> = []
  const sendEmail = vi.fn(async (message: EmailMessage) => {
    mails.push(message)
  })

  const options: AuthOptions = {
    baseUrl,
    storage,
    kv,
    clock: clock.now,
    vault: { keys: { '1': bytesToBase64(randomBytes(32)) }, activeKeyVersion: 1 },
    emailPassword: { hasher, breachedPasswordCheck: false, ...emailPasswordOverrides },
    sendEmail,
    logger: (level, event, fields) => logs.push({ level, event, fields }),
    ...otherOverrides,
  }
  const auth = createAuth(options)

  async function call(
    method: string,
    path: string,
    options: {
      body?: unknown
      cookie?: string
      headers?: Record<string, string>
      ip?: string
    } = {},
  ) {
    const headers: Record<string, string> = { origin: baseUrl, ...options.headers }
    if (options.body !== undefined) headers['content-type'] = 'application/json'
    if (options.cookie) headers.cookie = options.cookie
    const response = await auth.handler(
      new Request(`${baseUrl}/api/auth${path}`, {
        method,
        headers,
        body: options.body === undefined ? null : JSON.stringify(options.body),
      }),
      { ip: options.ip ?? '203.0.113.7' },
    )
    const text = await response.text()
    return { response, status: response.status, json: text ? JSON.parse(text) : undefined, text }
  }

  /** Waits for the fire-and-forget email delivery. */
  const mailed = (count = 1) => vi.waitFor(() => expect(mails.length).toBeGreaterThanOrEqual(count))

  /** `name=value` of the session cookie in a response. */
  const cookieOf = (response: Response) => response.headers.getSetCookie()[0]!.split(';')[0]!

  async function signUpVerified(email = 'ada@example.com', password = GOOD_PASSWORD) {
    await call('POST', '/sign-up/email', { body: { email, password } })
    const user = (await storage.users.byEmail(email))!
    await storage.users.update(user.id, { emailVerifiedAt: clock.now() })
    return user
  }

  return {
    auth,
    // Tests that override `vault` with a sealer do not read the keys back.
    options: options as AuthOptions & { vault: VaultConfig },
    storage,
    kv,
    clock,
    calls,
    mails,
    mailed,
    logs,
    sendEmail,
    call,
    cookieOf,
    signUpVerified,
  }
}
