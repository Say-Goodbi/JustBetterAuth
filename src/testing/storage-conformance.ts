import { describe, expect, it } from 'vitest'
import { StorageError, type Storage } from '../storage/types'
import {
  T0,
  makeAccount,
  makeSession,
  makeTwoFactor,
  makeUser,
  makeVerification,
  minutes,
  uniqueHash,
} from './fixtures'

export interface StorageHarness {
  storage: Storage
  close?(): Promise<void>
}

/**
 * Behaviour every Storage implementation must have. `create` must return an EMPTY
 * storage each call (fresh in-memory instance, or a truncated database).
 */
export function runStorageConformance(name: string, create: () => Promise<StorageHarness>): void {
  describe(`Storage conformance: ${name}`, () => {
    const withStorage = async (fn: (storage: Storage) => Promise<void>) => {
      const harness = await create()
      try {
        await fn(harness.storage)
      } finally {
        await harness.close?.()
      }
    }
    const rejectsWith = async (promise: Promise<unknown>, code: StorageError['code']) => {
      await expect(promise).rejects.toBeInstanceOf(StorageError)
      await expect(promise).rejects.toMatchObject({ code })
    }

    describe('users', () => {
      it('creates and reads by id and by email, case-insensitively', () =>
        withStorage(async (s) => {
          const user = makeUser({ email: 'Alice@Example.com', name: 'Alice', emailVerifiedAt: T0 })
          await s.users.create(user)
          expect(await s.users.byId(user.id)).toEqual(user)
          expect(await s.users.byEmail('alice@example.com')).toEqual(user)
          expect(await s.users.byEmail('ALICE@EXAMPLE.COM')).toEqual(user)
          expect(await s.users.byId('missing')).toBeNull()
          expect(await s.users.byEmail('nobody@example.com')).toBeNull()
        }))

      it('rejects a duplicate email regardless of case', () =>
        withStorage(async (s) => {
          await s.users.create(makeUser({ email: 'dup@example.com' }))
          await rejectsWith(s.users.create(makeUser({ email: 'DUP@example.com' })), 'conflict')
        }))

      it('updates fields and reports unknown ids', () =>
        withStorage(async (s) => {
          const user = makeUser()
          await s.users.create(user)
          const updated = await s.users.update(user.id, {
            name: 'New',
            emailVerifiedAt: T0,
            updatedAt: minutes(1),
          })
          expect(updated).toMatchObject({ id: user.id, name: 'New', emailVerifiedAt: T0 })
          expect(await s.users.byId(user.id)).toEqual(updated)
          await rejectsWith(s.users.update('missing', { name: 'x' }), 'not_found')
        }))

      it('refuses to change an email to one already in use', () =>
        withStorage(async (s) => {
          await s.users.create(makeUser({ email: 'a@example.com' }))
          const b = makeUser({ email: 'b@example.com' })
          await s.users.create(b)
          await rejectsWith(s.users.update(b.id, { email: 'A@example.com' }), 'conflict')
        }))

      it('returns copies: mutating a result does not change the stored row', () =>
        withStorage(async (s) => {
          const user = makeUser({ name: 'Original' })
          await s.users.create(user)
          const read = (await s.users.byId(user.id))!
          read.name = 'Mutated'
          expect((await s.users.byId(user.id))!.name).toBe('Original')
        }))

      it('delete cascades to accounts, sessions, verifications, two-factor and backup codes', () =>
        withStorage(async (s) => {
          const user = makeUser()
          await s.users.create(user)
          const account = await s.accounts.create(makeAccount(user.id))
          const session = await s.sessions.create(makeSession(user.id))
          const verification = await s.verifications.create(makeVerification(user.id))
          await s.twoFactor.upsert(makeTwoFactor(user.id))
          await s.backupCodes.replaceAll(user.id, [uniqueHash(), uniqueHash()])
          await s.users.delete(user.id)
          expect(await s.users.byId(user.id)).toBeNull()
          expect(await s.twoFactor.get(user.id)).toBeNull()
          expect(await s.backupCodes.countRemaining(user.id)).toBe(0)
          expect(await s.accounts.byId(account.id)).toBeNull()
          expect(await s.sessions.byTokenHash(session.tokenHash)).toBeNull()
          expect(
            await s.verifications.consumeByTokenHash(verification.tokenHash, 'verify_email', T0),
          ).toBeNull()
          await expect(s.users.delete(user.id)).resolves.toBeUndefined()
        }))
    })

    describe('accounts', () => {
      it('round-trips every field, including bytes and dates', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const account = makeAccount(user.id, {
            provider: 'github',
            providerAccountId: '12345',
            email: 'a@example.com',
            emailTrusted: true,
            label: 'Work',
            scopes: ['read:user', 'repo'],
            accessTokenEnc: new Uint8Array([9, 8, 7, 255, 0]),
            refreshTokenEnc: null,
            expiresAt: null,
            status: 'needs_reauth',
            profile: { handle: 'octocat', nested: { n: 1 } },
            lastRefreshedAt: minutes(5),
          })
          await s.accounts.create(account)
          expect(await s.accounts.byId(account.id)).toEqual(account)
          expect(await s.accounts.byProvider('github', '12345')).toEqual(account)
          expect(await s.accounts.byProvider('github', 'other')).toBeNull()
        }))

      it('rejects an account for an unknown user', () =>
        withStorage(async (s) => {
          await rejectsWith(s.accounts.create(makeAccount('no-such-user')), 'not_found')
        }))

      it('rejects the same provider account twice, even for another user', () =>
        withStorage(async (s) => {
          const a = await s.users.create(makeUser())
          const b = await s.users.create(makeUser())
          await s.accounts.create(
            makeAccount(a.id, { provider: 'google', providerAccountId: 'sub-1' }),
          )
          await rejectsWith(
            s.accounts.create(
              makeAccount(b.id, { provider: 'google', providerAccountId: 'sub-1' }),
            ),
            'conflict',
          )
        }))

      it('allows at most one login identity per user and provider', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const first = await s.accounts.create(
            makeAccount(user.id, { provider: 'google', isLoginIdentity: true }),
          )
          await rejectsWith(
            s.accounts.create(makeAccount(user.id, { provider: 'google', isLoginIdentity: true })),
            'conflict',
          )
          // other provider, or a data-only account of the same provider, is fine
          await s.accounts.create(
            makeAccount(user.id, { provider: 'github', isLoginIdentity: true }),
          )
          const dataOnly = await s.accounts.create(
            makeAccount(user.id, { provider: 'google', isLoginIdentity: false }),
          )
          // promoting it is refused while the first holds the flag, allowed after it is released
          await rejectsWith(s.accounts.update(dataOnly.id, { isLoginIdentity: true }), 'conflict')
          await s.accounts.update(first.id, { isLoginIdentity: false })
          expect(
            (await s.accounts.update(dataOnly.id, { isLoginIdentity: true })).isLoginIdentity,
          ).toBe(true)
        }))

      it('updates tokens and status', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const account = await s.accounts.create(makeAccount(user.id))
          const updated = await s.accounts.update(account.id, {
            accessTokenEnc: new Uint8Array([42]),
            encKeyVersion: 2,
            status: 'needs_reauth',
            lastRefreshedAt: minutes(3),
          })
          expect(updated).toMatchObject({
            encKeyVersion: 2,
            status: 'needs_reauth',
            lastRefreshedAt: minutes(3),
          })
          expect(updated.accessTokenEnc).toEqual(new Uint8Array([42]))
          await rejectsWith(s.accounts.update('missing', { status: 'active' }), 'not_found')
        }))

      it('lists a user accounts oldest first and deletes', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const newer = await s.accounts.create(makeAccount(user.id, { createdAt: minutes(10) }))
          const older = await s.accounts.create(makeAccount(user.id, { createdAt: minutes(1) }))
          expect((await s.accounts.listByUser(user.id)).map((a) => a.id)).toEqual([
            older.id,
            newer.id,
          ])
          await s.accounts.delete(older.id)
          expect((await s.accounts.listByUser(user.id)).map((a) => a.id)).toEqual([newer.id])
          expect(await s.accounts.listByUser('nobody')).toEqual([])
        }))

      it('listStaleKeys finds accounts sealed with another key version, oldest first, up to the limit', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const old1 = await s.accounts.create(
            makeAccount(user.id, { encKeyVersion: 1, createdAt: minutes(1) }),
          )
          const current = await s.accounts.create(
            makeAccount(user.id, { encKeyVersion: 2, createdAt: minutes(2) }),
          )
          const old2 = await s.accounts.create(
            makeAccount(user.id, { encKeyVersion: 3, createdAt: minutes(3) }),
          )
          expect((await s.accounts.listStaleKeys(2, 10)).map((a) => a.id)).toEqual([
            old1.id,
            old2.id,
          ])
          expect((await s.accounts.listStaleKeys(2, 1)).map((a) => a.id)).toEqual([old1.id])
          expect((await s.accounts.listStaleKeys(9, 10)).map((a) => a.id)).toHaveLength(3)
          void current
        }))
    })

    describe('sessions', () => {
      it('finds a session by token hash and rejects duplicates', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const session = makeSession(user.id, {
            ip: '203.0.113.5',
            userAgent: 'UA',
            amr: ['pwd', 'totp'],
          })
          await s.sessions.create(session)
          expect(await s.sessions.byTokenHash(session.tokenHash)).toEqual(session)
          expect(await s.sessions.byTokenHash(uniqueHash())).toBeNull()
          await rejectsWith(
            s.sessions.create(makeSession(user.id, { tokenHash: session.tokenHash })),
            'conflict',
          )
          await rejectsWith(s.sessions.create(makeSession('no-such-user')), 'not_found')
        }))

      it('updates expiry and last seen, lists newest first, deletes', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const older = await s.sessions.create(makeSession(user.id, { createdAt: minutes(1) }))
          const newer = await s.sessions.create(makeSession(user.id, { createdAt: minutes(2) }))
          const updated = await s.sessions.update(older.id, {
            expiresAt: minutes(120),
            lastSeenAt: minutes(9),
          })
          expect(updated).toMatchObject({ expiresAt: minutes(120), lastSeenAt: minutes(9) })
          expect((await s.sessions.listByUser(user.id)).map((x) => x.id)).toEqual([
            newer.id,
            older.id,
          ])
          await s.sessions.delete(newer.id)
          expect((await s.sessions.listByUser(user.id)).map((x) => x.id)).toEqual([older.id])
          await rejectsWith(s.sessions.update('missing', { lastSeenAt: T0 }), 'not_found')
        }))

      it('deleteByUser removes all sessions or all except one', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const other = await s.users.create(makeUser())
          const keep = await s.sessions.create(makeSession(user.id))
          await s.sessions.create(makeSession(user.id))
          const untouched = await s.sessions.create(makeSession(other.id))
          expect(await s.sessions.deleteByUser(user.id, { except: keep.id })).toBe(1)
          expect((await s.sessions.listByUser(user.id)).map((x) => x.id)).toEqual([keep.id])
          expect(await s.sessions.deleteByUser(user.id)).toBe(1)
          expect(await s.sessions.listByUser(other.id)).toHaveLength(1)
          expect(await s.sessions.byTokenHash(untouched.tokenHash)).not.toBeNull()
        }))

      it('deleteExpired removes idle- and absolute-expired sessions, treating "now" as expired', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const idleExpired = await s.sessions.create(
            makeSession(user.id, { expiresAt: minutes(10) }),
          )
          const absoluteExpired = await s.sessions.create(
            makeSession(user.id, { expiresAt: minutes(500), absoluteExpiresAt: minutes(10) }),
          )
          const live = await s.sessions.create(
            makeSession(user.id, { expiresAt: minutes(11), absoluteExpiresAt: minutes(500) }),
          )
          expect(await s.sessions.deleteExpired(minutes(10))).toBe(2)
          expect(await s.sessions.byTokenHash(idleExpired.tokenHash)).toBeNull()
          expect(await s.sessions.byTokenHash(absoluteExpired.tokenHash)).toBeNull()
          expect(await s.sessions.byTokenHash(live.tokenHash)).not.toBeNull()
        }))
    })

    describe('verifications', () => {
      it('consumes a token exactly once, even under concurrency', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const verification = await s.verifications.create(makeVerification(user.id))
          const results = await Promise.all(
            Array.from({ length: 10 }, () =>
              s.verifications.consumeByTokenHash(
                verification.tokenHash,
                'verify_email',
                minutes(1),
              ),
            ),
          )
          const winners = results.filter((row) => row !== null)
          expect(winners).toHaveLength(1)
          expect(winners[0]).toMatchObject({ id: verification.id, userId: user.id })
          expect(winners[0]!.consumedAt).toEqual(minutes(1))
        }))

      it('does not consume a token of another type, or an expired one (expiry instant counts as expired)', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const verification = await s.verifications.create(
            makeVerification(user.id, { expiresAt: minutes(30) }),
          )
          expect(
            await s.verifications.consumeByTokenHash(
              verification.tokenHash,
              'reset_password',
              minutes(1),
            ),
          ).toBeNull()
          expect(
            await s.verifications.consumeByTokenHash(
              verification.tokenHash,
              'verify_email',
              minutes(30),
            ),
          ).toBeNull()
          expect(
            await s.verifications.consumeByTokenHash(
              verification.tokenHash,
              'verify_email',
              minutes(29),
            ),
          ).not.toBeNull()
          expect(
            await s.verifications.consumeByTokenHash(uniqueHash(), 'verify_email', minutes(1)),
          ).toBeNull()
        }))

      it('deleteByUser removes all or one type', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const verify = await s.verifications.create(
            makeVerification(user.id, { type: 'verify_email' }),
          )
          const reset = await s.verifications.create(
            makeVerification(user.id, { type: 'reset_password' }),
          )
          expect(await s.verifications.deleteByUser(user.id, 'reset_password')).toBe(1)
          expect(
            await s.verifications.consumeByTokenHash(reset.tokenHash, 'reset_password', minutes(1)),
          ).toBeNull()
          expect(await s.verifications.deleteByUser(user.id)).toBe(1)
          expect(
            await s.verifications.consumeByTokenHash(verify.tokenHash, 'verify_email', minutes(1)),
          ).toBeNull()
        }))

      it('deleteExpired removes expired and consumed rows only, treating "now" as expired', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const live = await s.verifications.create(
            makeVerification(user.id, { expiresAt: minutes(30) }),
          )
          await s.verifications.create(makeVerification(user.id, { expiresAt: minutes(10) }))
          await s.verifications.create(makeVerification(user.id, { expiresAt: minutes(5) }))
          const used = await s.verifications.create(
            makeVerification(user.id, { expiresAt: minutes(30) }),
          )
          await s.verifications.consumeByTokenHash(used.tokenHash, 'verify_email', minutes(1))

          expect(await s.verifications.deleteExpired(minutes(10))).toBe(3)
          expect(await s.verifications.deleteExpired(minutes(10))).toBe(0)
          expect(
            await s.verifications.consumeByTokenHash(live.tokenHash, 'verify_email', minutes(11)),
          ).not.toBeNull()
        }))
    })

    describe('twoFactor', () => {
      it('round-trips an enrollment, bytes and dates included, and replaces it on upsert', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          expect(await s.twoFactor.get(user.id)).toBeNull()
          const first = makeTwoFactor(user.id, { encKeyVersion: 3, createdAt: minutes(2) })
          expect(await s.twoFactor.upsert(first)).toEqual(first)
          expect(await s.twoFactor.get(user.id)).toEqual(first)

          const confirmed = makeTwoFactor(user.id, {
            secretEnc: new Uint8Array([9, 9, 9]),
            confirmedAt: minutes(5),
            lastUsedStep: 55_000_000,
            createdAt: minutes(5),
          })
          await s.twoFactor.upsert(confirmed)
          expect(await s.twoFactor.get(user.id)).toEqual(confirmed)
        }))

      it('refuses an enrollment for a user that does not exist', () =>
        withStorage(async (s) => {
          await rejectsWith(s.twoFactor.upsert(makeTwoFactor(makeUser().id)), 'not_found')
          await rejectsWith(s.twoFactor.upsert(makeTwoFactor('not-a-uuid')), 'not_found')
        }))

      it('markStep accepts only a newer step than the last one, and only for an existing enrollment', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          expect(await s.twoFactor.markStep(user.id, 10)).toBe(false) // no enrollment
          await s.twoFactor.upsert(makeTwoFactor(user.id))
          expect(await s.twoFactor.markStep(user.id, 10)).toBe(true)
          expect(await s.twoFactor.markStep(user.id, 10)).toBe(false)
          expect(await s.twoFactor.markStep(user.id, 9)).toBe(false)
          expect(await s.twoFactor.markStep(user.id, 11)).toBe(true)
          expect((await s.twoFactor.get(user.id))!.lastUsedStep).toBe(11)
          expect(await s.twoFactor.markStep('nobody', 1)).toBe(false)
        }))

      it('markStep has one winner among concurrent attempts with the same step', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          await s.twoFactor.upsert(makeTwoFactor(user.id))
          const results = await Promise.all(
            Array.from({ length: 10 }, () => s.twoFactor.markStep(user.id, 42)),
          )
          expect(results.filter(Boolean)).toHaveLength(1)
        }))

      it('delete removes the enrollment and is harmless twice', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          await s.twoFactor.upsert(makeTwoFactor(user.id))
          await s.twoFactor.delete(user.id)
          expect(await s.twoFactor.get(user.id)).toBeNull()
          await expect(s.twoFactor.delete(user.id)).resolves.toBeUndefined()
        }))
    })

    describe('backupCodes', () => {
      it('replaceAll replaces every code, used or not, and counts what is left', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const [a, b, c] = [uniqueHash(), uniqueHash(), uniqueHash()]
          await s.backupCodes.replaceAll(user.id, [a, b, c])
          expect(await s.backupCodes.countRemaining(user.id)).toBe(3)
          expect(await s.backupCodes.consume(user.id, a, T0)).toBe(true)
          expect(await s.backupCodes.countRemaining(user.id)).toBe(2)

          const d = uniqueHash()
          await s.backupCodes.replaceAll(user.id, [d])
          expect(await s.backupCodes.countRemaining(user.id)).toBe(1)
          expect(await s.backupCodes.consume(user.id, a, T0)).toBe(false) // the old set is gone, used or not
          expect(await s.backupCodes.consume(user.id, d, T0)).toBe(true)
          await s.backupCodes.replaceAll(user.id, [])
          expect(await s.backupCodes.countRemaining(user.id)).toBe(0)
        }))

      it('consume works once per code, and only for the owner', () =>
        withStorage(async (s) => {
          const ada = await s.users.create(makeUser())
          const grace = await s.users.create(makeUser())
          const code = uniqueHash()
          await s.backupCodes.replaceAll(ada.id, [code])
          expect(await s.backupCodes.consume(grace.id, code, T0)).toBe(false)
          expect(await s.backupCodes.consume(ada.id, uniqueHash(), T0)).toBe(false)
          expect(await s.backupCodes.consume(ada.id, code, T0)).toBe(true)
          expect(await s.backupCodes.consume(ada.id, code, T0)).toBe(false)
        }))

      it('two users may hold the same code hash', () =>
        withStorage(async (s) => {
          const ada = await s.users.create(makeUser())
          const grace = await s.users.create(makeUser())
          const shared = uniqueHash()
          await s.backupCodes.replaceAll(ada.id, [shared])
          await s.backupCodes.replaceAll(grace.id, [shared])
          expect(await s.backupCodes.consume(ada.id, shared, T0)).toBe(true)
          expect(await s.backupCodes.countRemaining(grace.id)).toBe(1)
        }))

      it('ten concurrent uses of one code have exactly one winner', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const code = uniqueHash()
          await s.backupCodes.replaceAll(user.id, [code])
          const results = await Promise.all(
            Array.from({ length: 10 }, () => s.backupCodes.consume(user.id, code, T0)),
          )
          expect(results.filter(Boolean)).toHaveLength(1)
        }))

      it('two replacements at once leave exactly one of the two sets, never a mixture', () =>
        withStorage(async (s) => {
          const user = await s.users.create(makeUser())
          const first = Array.from({ length: 10 }, () => uniqueHash())
          const second = Array.from({ length: 10 }, () => uniqueHash())
          await Promise.all([
            s.backupCodes.replaceAll(user.id, first),
            s.backupCodes.replaceAll(user.id, second),
          ])
          expect(await s.backupCodes.countRemaining(user.id)).toBe(10)
        }))

      it('refuses codes for a user that does not exist, also an empty set', () =>
        withStorage(async (s) => {
          await rejectsWith(s.backupCodes.replaceAll(makeUser().id, []), 'not_found')
          await rejectsWith(s.backupCodes.replaceAll(makeUser().id, [uniqueHash()]), 'not_found')
          expect(await s.backupCodes.countRemaining('nobody')).toBe(0)
          expect(await s.backupCodes.consume('nobody', uniqueHash(), T0)).toBe(false)
        }))
    })

    describe('transaction', () => {
      it('commits and returns the callback value', () =>
        withStorage(async (s) => {
          const user = makeUser()
          const result = await s.transaction(async (tx) => {
            await tx.users.create(user)
            return 'done'
          })
          expect(result).toBe('done')
          expect(await s.users.byId(user.id)).not.toBeNull()
        }))

      it('rolls everything back when the callback throws', () =>
        withStorage(async (s) => {
          const existing = await s.users.create(makeUser())
          const created = makeUser()
          await expect(
            s.transaction(async (tx) => {
              await tx.users.create(created)
              await tx.users.update(existing.id, { name: 'changed' })
              await tx.sessions.create(makeSession(created.id))
              throw new Error('boom')
            }),
          ).rejects.toThrow('boom')
          expect(await s.users.byId(created.id)).toBeNull()
          expect((await s.users.byId(existing.id))!.name).toBeNull()
          expect(await s.sessions.listByUser(created.id)).toEqual([])
        }))
    })
  })
}
