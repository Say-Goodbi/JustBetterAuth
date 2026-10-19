import { afterAll, beforeAll, inject } from 'vitest'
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
