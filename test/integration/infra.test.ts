import { Redis } from 'ioredis'
import { describe, expect, inject, it } from 'vitest'
import { connect } from './helpers'

// The integration tests TRUNCATE tables and FLUSH Redis. These checks make sure they can only ever
// do that to throwaway data, never to the development stack.
describe('integration test environment', () => {
  it('uses a throwaway database, not the development one', async () => {
    const conn = connect(inject('databaseUrl'))
    try {
      const [row] = await conn.client<{ name: string }[]>`select current_database() as name`
      expect(row!.name).toMatch(/^jba_test_[0-9a-f]{12}$/)
    } finally {
      await conn.close()
    }
  })

  it('contains nothing but JustBetterAuth tables (no development data can be in here)', async () => {
    const conn = connect(inject('databaseUrl'))
    try {
      const tables =
        await conn.client`select table_name from information_schema.tables where table_schema = 'public'`
      // Other test files migrate this database, so it may hold jba_* tables; it must hold nothing else.
      for (const table of tables) expect(table.table_name).toMatch(/^jba_/)
    } finally {
      await conn.close()
    }
  })

  it('uses Redis logical database 15, the only one the tests may flush', async () => {
    expect(new URL(inject('redisUrl')).pathname).toBe('/15')
    const client = new Redis(inject('redisUrl'))
    try {
      expect(client.options.db).toBe(15)
      expect(await client.ping()).toBe('PONG')
    } finally {
      client.disconnect()
    }
  })
})
