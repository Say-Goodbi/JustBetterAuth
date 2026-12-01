import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest'
import { drizzleStorage } from '../../src/adapters/drizzle/storage'
import { migrate } from '../../src/adapters/drizzle/migrate'
import { runStorageConformance } from '../../src/testing/storage-conformance'
import { connect } from './helpers'

const conn = connect(inject('databaseUrl'))

beforeAll(async () => {
  await migrate(conn.db)
})

afterAll(async () => {
  await conn.close()
})

// The same suite the in-memory adapter passes, now against real Postgres.
runStorageConformance('drizzle + postgres', async () => {
  await conn.client`truncate table jba_user cascade`
  return { storage: drizzleStorage(conn.db) }
})

describe('cleanup on a large backlog (drizzle + postgres)', () => {
  it('deletes more expired rows than one batch holds, and keeps the live ones', async () => {
    await conn.client`truncate table jba_user cascade`
    const [user] = await conn.client<{ id: string }[]>`
      insert into jba_user (id, email, created_at, updated_at)
      values (gen_random_uuid(), 'bulk@example.com', now(), now()) returning id`
    const now = new Date()
    await conn.client`
      insert into jba_session (id, user_id, token_hash, expires_at, absolute_expires_at,
        created_at, last_seen_at)
      select gen_random_uuid(), ${user!.id}, decode(md5(g::text), 'hex'),
        now() + case when g <= 2500 then interval '-1 hour' else interval '1 hour' end,
        now() + interval '1 day', now(), now()
      from generate_series(1, 2510) g`
    expect(await drizzleStorage(conn.db).sessions.deleteExpired(now)).toBe(2500)
    expect(await conn.client`select 1 from jba_session`).toHaveLength(10)
  })
})
