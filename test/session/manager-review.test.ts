import { beforeEach, describe, expect, it } from 'vitest'
import { createMemoryStorage } from '../../src/adapters/memory/storage'
import { AuthError } from '../../src/core/errors'
import { createSessionManager } from '../../src/session/manager'
import type { Storage } from '../../src/storage/types'
import { createFakeClock, type FakeClock } from '../../src/testing/clock'
import { makeUser } from '../../src/testing/fixtures'

const DAY = 24 * 60 * 60_000

function build(storage: Storage, clock: FakeClock) {
  return createSessionManager({
    storage,
    clock: clock.now,
    idleTtlSeconds: 7 * 24 * 3600,
    absoluteTtlSeconds: 30 * 24 * 3600,
    freshSeconds: 600,
  })
}

// Final review, Important findings 3 and 4.
describe('session manager: races and rotation of dead sessions', () => {
  let storage: Storage
  let clock: FakeClock
  let userId: string

  beforeEach(async () => {
    storage = createMemoryStorage()
    clock = createFakeClock()
    userId = (await storage.users.create(makeUser())).id
  })

  it('treats a session revoked between the read and the slide as no session, not a 500', async () => {
    // The row disappears (logout elsewhere) right before validate writes its slide.
    const racing: Storage = {
      ...storage,
      sessions: {
        ...storage.sessions,
        update: async (id, patch) => {
          await storage.sessions.delete(id)
          return storage.sessions.update(id, patch)
        },
      },
    }
    const sessions = build(racing, clock)
    const { token } = await sessions.create({ userId, amr: ['pwd'] })
    clock.advance(2 * 60_000) // past the touch interval, so validate tries to write
    await expect(sessions.validate(token)).resolves.toBeNull()
  })

  it('refuses to rotate a revoked session instead of minting a fresh one', async () => {
    const sessions = build(storage, clock)
    const { session } = await sessions.create({ userId, amr: ['pwd'] })
    await sessions.revoke(session.id)
    await expect(sessions.rotate(session)).rejects.toMatchObject({ code: 'UNAUTHENTICATED' })
    await expect(sessions.rotate(session)).rejects.toBeInstanceOf(AuthError)
    expect(await storage.sessions.listByUser(userId)).toEqual([])
  })

  it('refuses to rotate an expired session', async () => {
    const sessions = build(storage, clock)
    const { token, session } = await sessions.create({ userId, amr: ['pwd'] })
    clock.advance(8 * DAY) // past the 7-day idle expiry
    await expect(sessions.rotate(session)).rejects.toMatchObject({ code: 'UNAUTHENTICATED' })
    expect(await sessions.validate(token)).toBeNull()
    expect(await storage.sessions.listByUser(userId)).toEqual([])
  })

  it('keeps the absolute cap and the original login time across rotation', async () => {
    const sessions = build(storage, clock)
    const first = await sessions.create({ userId, amr: ['pwd'] })
    clock.advance(5 * DAY) // stay within the 7-day idle window, using the session as a person would
    await sessions.validate(first.token)
    clock.advance(5 * DAY)
    const current = (await sessions.validate(first.token))!
    const rotated = await sessions.rotate(current)
    // Rotation is not a new login: it must not restart the 30-day hard cap or look "fresh".
    expect(rotated.session.absoluteExpiresAt).toEqual(first.session.absoluteExpiresAt)
    expect(rotated.session.createdAt).toEqual(first.session.createdAt)
    expect(sessions.isFresh(rotated.session)).toBe(false)
    // The idle expiry still slides from now, capped by the absolute expiry.
    expect(rotated.session.expiresAt.getTime()).toBe(clock.now().getTime() + 7 * DAY)
  })

  it('caps the idle expiry of a rotated session at the inherited absolute expiry', async () => {
    const sessions = build(storage, clock)
    const first = await sessions.create({ userId, amr: ['pwd'] })
    for (let i = 0; i < 4; i++) {
      clock.advance(6 * DAY)
      await sessions.validate(first.token)
    }
    clock.advance(4 * DAY) // day 28 of 30
    const current = (await sessions.validate(first.token))!
    const rotated = await sessions.rotate(current)
    expect(rotated.session.expiresAt).toEqual(first.session.absoluteExpiresAt)
  })
})
