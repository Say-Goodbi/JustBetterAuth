import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest'
import { migrate } from '../../src/adapters/drizzle/migrate'
import { drizzleStorage } from '../../src/adapters/drizzle/storage'
import { StorageError } from '../../src/storage/types'
import { makeAccount, makeSession, makeUser, uniqueHash } from '../../src/testing/fixtures'
import { connect } from './helpers'

const conn = connect(inject('databaseUrl'))

beforeAll(async () => {
  await migrate(conn.db)
})

beforeEach(async () => {
  await conn.client`truncate table jba_user cascade`
})

afterAll(async () => {
  await conn.close()
})

describe('drizzle storage: error translation', () => {
  it('turns a unique violation into a conflict that does not echo the data', async () => {
    const reported: unknown[] = []
    const storage = drizzleStorage(conn.db, { onError: (error) => reported.push(error) })
    await storage.users.create(makeUser({ email: 'secret.person@example.com' }))

    const error = await storage.users
      .create(makeUser({ email: 'secret.person@example.com' }))
      .catch((e: unknown) => e)
    expect(error).toBeInstanceOf(StorageError)
    expect((error as StorageError).code).toBe('conflict')
    // Driver errors can include the query text and its parameters; those may be secrets.
    expect((error as StorageError).message).not.toMatch(/secret\.person|insert|jba_user|\$1/i)
    // ...but the original is available to the application's own (redacted) logging.
    expect(reported).toHaveLength(1)
  })

  it('turns a foreign-key violation into not_found without leaking the id', async () => {
    const storage = drizzleStorage(conn.db)
    const orphan = makeAccount('019b76da-a800-7447-9d58-36ba142e669f') // a valid uuid of no user
    const error = await storage.accounts.create(orphan).catch((e: unknown) => e)
    expect(error).toMatchObject({ code: 'not_found' })
    expect((error as StorageError).message).not.toContain('019b76da')
  })

  it('does not echo token hashes when a session hash collides', async () => {
    const storage = drizzleStorage(conn.db)
    const user = await storage.users.create(makeUser())
    const first = await storage.sessions.create(makeSession(user.id))
    const error = await storage.sessions
      .create(makeSession(user.id, { tokenHash: first.tokenHash }))
      .catch((e: unknown) => e)
    expect(error).toMatchObject({ code: 'conflict' })
    expect((error as StorageError).message).not.toMatch(/[0-9a-f]{16}/i)
  })

  it('reports an unreachable database as unavailable, not as a raw driver error', async () => {
    const dead = connect(inject('databaseUrl'))
    await dead.close()
    const storage = drizzleStorage(dead.db)
    const error = await storage.users.byEmail('a@example.com').catch((e: unknown) => e)
    expect(error).toBeInstanceOf(StorageError)
    expect((error as StorageError).code).toBe('unavailable')
  })

  it('lets an error thrown by a transaction callback through untouched, and rolls back', async () => {
    const storage = drizzleStorage(conn.db)
    const mine = new Error('my own failure')
    const user = makeUser()
    const error = await storage
      .transaction(async (tx) => {
        await tx.users.create(user)
        throw mine
      })
      .catch((e: unknown) => e)
    expect(error).toBe(mine)
    expect(await storage.users.byId(user.id)).toBeNull()
  })

  it('translates a storage error raised inside a transaction and still rolls back', async () => {
    const storage = drizzleStorage(conn.db)
    const survivor = await storage.users.create(makeUser({ email: 'kept@example.com' }))
    const newcomer = makeUser()
    const error = await storage
      .transaction(async (tx) => {
        await tx.users.create(newcomer)
        await tx.users.create(makeUser({ email: 'KEPT@example.com' })) // conflicts with the survivor
      })
      .catch((e: unknown) => e)
    expect(error).toMatchObject({ code: 'conflict' })
    expect(await storage.users.byId(newcomer.id)).toBeNull()
    expect(await storage.users.byId(survivor.id)).not.toBeNull()
  })

  it('treats an inner transaction as a savepoint: its failure does not undo the outer work', async () => {
    const storage = drizzleStorage(conn.db)
    const outer = makeUser()
    const inner = makeUser()
    await storage.transaction(async (tx) => {
      await tx.users.create(outer)
      await tx
        .transaction(async (nested) => {
          await nested.users.create(inner)
          throw new Error('inner failed')
        })
        .catch(() => undefined)
    })
    expect(await storage.users.byId(outer.id)).not.toBeNull()
    expect(await storage.users.byId(inner.id)).toBeNull()
  })

  it('ignores explicit undefined in a patch instead of overwriting the column', async () => {
    const storage = drizzleStorage(conn.db)
    const user = await storage.users.create(makeUser({ name: 'Keep Me' }))
    const updated = await storage.users.update(user.id, {
      name: undefined,
      image: 'https://example.com/a.png',
    })
    expect(updated.name).toBe('Keep Me')
    expect(updated.image).toBe('https://example.com/a.png')
    expect((await storage.users.update(user.id, {})).name).toBe('Keep Me')
  })

  it('round-trips awkward values: unicode, case in emails, bytes with every value, millisecond times', async () => {
    const storage = drizzleStorage(conn.db)
    const user = await storage.users.create(
      makeUser({ email: 'Üser.Case@Example.COM', name: 'Zoë 🔐' }),
    )
    expect((await storage.users.byEmail('üSER.case@example.com'))?.id).toBe(user.id)
    expect((await storage.users.byId(user.id))?.name).toBe('Zoë 🔐')

    const everyByte = Uint8Array.from({ length: 256 }, (_, i) => i)
    const account = await storage.accounts.create(
      makeAccount(user.id, {
        accessTokenEnc: everyByte,
        createdAt: new Date('2026-03-01T12:00:00.123Z'),
      }),
    )
    const read = (await storage.accounts.byId(account.id))!
    expect(read.accessTokenEnc).toEqual(everyByte)
    expect(read.createdAt.toISOString()).toBe('2026-03-01T12:00:00.123Z')
    expect(uniqueHash()).toBeInstanceOf(Uint8Array)
  })
})

describe('drizzle storage: rejected values are reported as invalid, not as an outage', () => {
  it('rejects a NUL character in text (Postgres cannot store it)', async () => {
    const storage = drizzleStorage(conn.db)
    const error = await storage.users
      .create(makeUser({ name: 'bad\u0000name' }))
      .catch((e: unknown) => e)
    expect(error).toBeInstanceOf(StorageError)
    expect((error as StorageError).code).toBe('invalid')
  })

  it('rejects a malformed ip address in a session', async () => {
    const storage = drizzleStorage(conn.db)
    const user = await storage.users.create(makeUser())
    const error = await storage.sessions
      .create(makeSession(user.id, { ip: 'not-an-ip' }))
      .catch((e: unknown) => e)
    expect((error as StorageError).code).toBe('invalid')
  })

  it('rejects a number that does not fit its column', async () => {
    const storage = drizzleStorage(conn.db)
    const user = await storage.users.create(makeUser())
    const error = await storage.accounts
      .create(makeAccount(user.id, { encKeyVersion: 40_000 }))
      .catch((e: unknown) => e)
    expect((error as StorageError).code).toBe('invalid')
  })

  it('still reports a genuine outage as unavailable', async () => {
    const dead = connect(inject('databaseUrl'))
    await dead.close()
    const error = await drizzleStorage(dead.db)
      .users.byId('019b76da-a800-7447-9d58-36ba142e669f')
      .catch((e: unknown) => e)
    expect((error as StorageError).code).toBe('unavailable')
  })
})
