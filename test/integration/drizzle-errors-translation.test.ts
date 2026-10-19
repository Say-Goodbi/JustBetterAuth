import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest'
import { migrate } from '../../src/adapters/drizzle/migrate'
import { drizzleStorage } from '../../src/adapters/drizzle/storage'
import { StorageError, type AccountStatus } from '../../src/storage/types'
import { makeAccount, makeUser } from '../../src/testing/fixtures'
import { connect, createDatabase } from './helpers'

// Final review, Important findings 1 and 2.
const conn = connect(inject('databaseUrl'))
const UNKNOWN_ID = '019b76da-a800-7447-9d58-36ba142e669f'

beforeAll(async () => {
  await migrate(conn.db)
})

beforeEach(async () => {
  await conn.client`truncate table jba_user cascade`
})

afterAll(async () => {
  await conn.close()
})

describe('transaction: the callback own errors are never translated', () => {
  it.each([
    ['a network error code', 'ECONNREFUSED'],
    ['a lookup failure', 'ENOTFOUND'],
    ['a 5-character code that looks like a SQLSTATE', 'EPERM'],
    ['a timeout', 'ETIMEDOUT'],
  ])('passes %s through as the very same error and does not report it', async (_name, code) => {
    const reported: unknown[] = []
    const storage = drizzleStorage(conn.db, { onError: (error) => reported.push(error) })
    // e.g. the callback sends a mail or calls an HTTP API after writing, and that fails
    const mine = Object.assign(new Error('mail server down'), { code })
    const error = await storage
      .transaction(async (tx) => {
        await tx.users.create(makeUser())
        throw mine
      })
      .catch((e: unknown) => e)
    expect(error).toBe(mine)
    expect(reported).toEqual([])
  })

  it('passes a StorageError raised by the callback through unchanged', async () => {
    const storage = drizzleStorage(conn.db)
    const mine = new StorageError('conflict', 'my own conflict')
    const error = await storage
      .transaction(async () => {
        throw mine
      })
      .catch((e: unknown) => e)
    expect(error).toBe(mine)
  })

  it('still translates and reports a failure of the transaction machinery itself', async () => {
    const dead = connect(inject('databaseUrl'))
    await dead.close()
    const reported: unknown[] = []
    const storage = drizzleStorage(dead.db, { onError: (error) => reported.push(error) })
    const error = await storage.transaction(async () => 'never').catch((e: unknown) => e)
    expect(error).toBeInstanceOf(StorageError)
    expect((error as StorageError).code).toBe('unavailable')
    expect(reported).toHaveLength(1)
  })
})

describe('constraint violations are the caller data, not an outage', () => {
  it('reports a NOT NULL violation as invalid', async () => {
    const storage = drizzleStorage(conn.db)
    const user = await storage.users.create(makeUser())
    const error = await storage.accounts
      .create(makeAccount(user.id, { label: null as unknown as string }))
      .catch((e: unknown) => e)
    expect(error).toBeInstanceOf(StorageError)
    expect((error as StorageError).code).toBe('invalid')
  })

  it('reports a CHECK violation (an unknown status) as invalid', async () => {
    const storage = drizzleStorage(conn.db)
    const user = await storage.users.create(makeUser())
    const error = await storage.accounts
      .create(makeAccount(user.id, { status: 'bogus' as AccountStatus }))
      .catch((e: unknown) => e)
    expect((error as StorageError).code).toBe('invalid')
  })
})

describe('everything else the database says is sanitized', () => {
  it('turns "table does not exist" (an unmigrated database) into a StorageError with no SQL in it', async () => {
    const database = await createDatabase(inject('adminUrl'))
    const fresh = connect(database.url)
    try {
      const reported: unknown[] = []
      const storage = drizzleStorage(fresh.db, { onError: (error) => reported.push(error) })
      const error = await storage.users.byId(UNKNOWN_ID).catch((e: unknown) => e)
      expect(error).toBeInstanceOf(StorageError)
      expect((error as StorageError).code).toBe('unavailable')
      expect((error as StorageError).message).not.toMatch(/select|from|jba_user|\$1|relation/i)
      expect(reported).toHaveLength(1) // the original reaches the app's own (redacted) logging
    } finally {
      await fresh.close()
      await database.drop()
    }
  })

  it('explains that a failed statement aborted the surrounding transaction', async () => {
    const storage = drizzleStorage(conn.db)
    const user = await storage.users.create(makeUser({ email: 'dup@example.com' }))
    const error = await storage
      .transaction(async (tx) => {
        // "try, and fall back on conflict" works on the in-memory adapter but not here: after a
        // failed statement Postgres refuses everything else in the same transaction.
        await tx.users.create(makeUser({ email: 'dup@example.com' })).catch(() => undefined)
        await tx.users.byId(user.id)
      })
      .catch((e: unknown) => e)
    expect(error).toBeInstanceOf(StorageError)
    expect((error as StorageError).code).toBe('unavailable')
    expect((error as StorageError).message).toMatch(/aborted/)
  })
})
