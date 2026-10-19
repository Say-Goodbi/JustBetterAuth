import { beforeEach, describe, expect, it } from 'vitest'
import { createMemoryStorage } from '../../src/adapters/memory/storage'
import { bytesToBase64Url } from '../../src/crypto/encoding'
import { createSessionManager, type SessionManager } from '../../src/session/manager'
import type { Storage } from '../../src/storage/types'
import { createFakeClock, type FakeClock } from '../../src/testing/clock'
import { makeUser } from '../../src/testing/fixtures'

const MIN = 60_000
const DAY = 24 * 60 * MIN

describe('session manager', () => {
  let storage: Storage
  let clock: FakeClock
  let sessions: SessionManager
  let userId: string

  beforeEach(async () => {
    storage = createMemoryStorage()
    clock = createFakeClock()
    sessions = createSessionManager({
      storage,
      clock: clock.now,
      idleTtlSeconds: 7 * 24 * 3600,
      absoluteTtlSeconds: 30 * 24 * 3600,
      freshSeconds: 600,
    })
    userId = (await storage.users.create(makeUser())).id
  })

  it('creates a session whose raw token is never stored', async () => {
    const { token, session } = await sessions.create({
      userId,
      amr: ['pwd'],
      ip: '203.0.113.1',
      userAgent: 'UA',
    })
    expect(token.length).toBeGreaterThanOrEqual(43)
    expect(bytesToBase64Url(session.tokenHash)).not.toContain(token)
    expect(session).toMatchObject({ userId, amr: ['pwd'], ip: '203.0.113.1', mfaVerifiedAt: null })
    expect((await sessions.validate(token))!.id).toBe(session.id)
  })

  it('records MFA completion when asked', async () => {
    const { session } = await sessions.create({ userId, amr: ['pwd', 'totp'], mfaVerified: true })
    expect(session.mfaVerifiedAt).toEqual(clock.now())
  })

  it('rejects missing, unknown, oversized and tampered tokens', async () => {
    const { token } = await sessions.create({ userId, amr: ['pwd'] })
    expect(await sessions.validate(null)).toBeNull()
    expect(await sessions.validate('')).toBeNull()
    expect(await sessions.validate('x'.repeat(5000))).toBeNull()
    expect(await sessions.validate(token + 'x')).toBeNull()
    expect(await sessions.validate(token.slice(0, -1))).toBeNull()
  })

  it('expires after the idle ttl, treating the expiry instant as expired, and deletes the row', async () => {
    const { token, session } = await sessions.create({ userId, amr: ['pwd'] })
    clock.advance(7 * DAY - 1)
    expect(await sessions.validate(token)).not.toBeNull()
    // that validate slid the expiry; jump past it
    clock.advance(7 * DAY)
    expect(await sessions.validate(token)).toBeNull()
    expect(await storage.sessions.listByUser(userId)).toEqual([])
    expect(session.id).toBeTruthy()
  })

  it('slides the idle expiry on use but never beyond the absolute cap', async () => {
    const { token, session } = await sessions.create({ userId, amr: ['pwd'] })
    clock.advance(6 * DAY)
    const slid = (await sessions.validate(token))!
    expect(slid.expiresAt.getTime()).toBe(clock.now().getTime() + 7 * DAY)
    // keep it alive daily until the 30-day cap
    for (let day = 7; day <= 29; day++) {
      clock.advance(DAY)
      expect(await sessions.validate(token)).not.toBeNull()
    }
    const last = (await sessions.validate(token))!
    expect(last.expiresAt.getTime()).toBeLessThanOrEqual(session.absoluteExpiresAt.getTime())
    clock.advance(DAY + MIN)
    expect(await sessions.validate(token)).toBeNull()
  })

  it('writes lastSeenAt at most once per touch interval', async () => {
    const { token, session } = await sessions.create({ userId, amr: ['pwd'] })
    clock.advance(30_000)
    expect((await sessions.validate(token))!.lastSeenAt).toEqual(session.lastSeenAt)
    clock.advance(31_000)
    expect((await sessions.validate(token))!.lastSeenAt).toEqual(clock.now())
  })

  it('tolerates concurrent validation of the same token', async () => {
    const { token } = await sessions.create({ userId, amr: ['pwd'] })
    clock.advance(2 * MIN)
    const results = await Promise.all(Array.from({ length: 5 }, () => sessions.validate(token)))
    expect(results.every((s) => s !== null)).toBe(true)
  })

  it('knows when a login is recent', async () => {
    const { session } = await sessions.create({ userId, amr: ['pwd'] })
    expect(sessions.isFresh(session)).toBe(true)
    clock.advance(600_000)
    expect(sessions.isFresh(session)).toBe(true)
    clock.advance(1)
    expect(sessions.isFresh(session)).toBe(false)
  })

  it('rotate issues a new token and kills the old one', async () => {
    const first = await sessions.create({
      userId,
      amr: ['pwd', 'totp'],
      mfaVerified: true,
      ip: '203.0.113.9',
    })
    const second = await sessions.rotate(first.session)
    expect(second.token).not.toBe(first.token)
    expect(await sessions.validate(first.token)).toBeNull()
    const kept = (await sessions.validate(second.token))!
    expect(kept).toMatchObject({ userId, amr: ['pwd', 'totp'], ip: '203.0.113.9' })
    expect(kept.mfaVerifiedAt).not.toBeNull()
    expect(await storage.sessions.listByUser(userId)).toHaveLength(1)
  })

  it('revokes one session or all (optionally keeping the current one)', async () => {
    const a = await sessions.create({ userId, amr: ['pwd'] })
    const b = await sessions.create({ userId, amr: ['pwd'] })
    const c = await sessions.create({ userId, amr: ['pwd'] })
    await sessions.revoke(a.session.id)
    expect(await sessions.validate(a.token)).toBeNull()
    expect(await sessions.revokeAll(userId, { except: b.session.id })).toBe(1)
    expect(await sessions.validate(c.token)).toBeNull()
    expect(await sessions.validate(b.token)).not.toBeNull()
  })
})
