import { getTableConfig } from 'drizzle-orm/pg-core'
import { sql } from 'drizzle-orm'
import { afterEach, beforeEach, describe, expect, inject, it } from 'vitest'
import { migrate, schemaVersion } from '../../src/adapters/drizzle/migrate'
import { migrations } from '../../src/adapters/drizzle/migrations.generated'
import { jbaTables } from '../../src/adapters/drizzle/schema'
import { ConfigError } from '../../src/core/errors'
import { connect, createDatabase } from './helpers'

type Conn = ReturnType<typeof connect>

describe('migrate (real Postgres)', () => {
  let database: Awaited<ReturnType<typeof createDatabase>>
  let conn: Conn

  beforeEach(async () => {
    database = await createDatabase(inject('adminUrl'))
    conn = connect(database.url)
  })

  afterEach(async () => {
    await conn.close()
    await database.drop()
  })

  const tableExists = async (name: string) =>
    (await conn.client`select to_regclass(${name}) as name`)[0]!.name !== null

  it('creates the schema on an empty database, including the citext extension', async () => {
    expect(await schemaVersion(conn.db)).toBe(0)
    const result = await migrate(conn.db)
    expect(result).toEqual({ applied: [1, 2, 3], version: 3 })
    for (const table of [
      'jba_user',
      'jba_account',
      'jba_session',
      'jba_verification',
      'jba_two_factor',
      'jba_backup_code',
      'jba_migrations',
    ]) {
      expect(await tableExists(table)).toBe(true)
    }
    expect(await schemaVersion(conn.db)).toBe(3)
  })

  it('is idempotent', async () => {
    await migrate(conn.db)
    expect(await migrate(conn.db)).toEqual({ applied: [], version: 3 })
  })

  it('survives several processes migrating at once: exactly one applies it', async () => {
    const results = await Promise.all(Array.from({ length: 6 }, () => migrate(conn.db)))
    // exactly one process applied the migrations, each of them once
    expect(results.flatMap((result) => result.applied)).toEqual([1, 2, 3])
    expect(results.every((result) => result.version === 3)).toBe(true)
  })

  it('is all-or-nothing: a failing migration leaves no trace of earlier ones', async () => {
    const broken = [
      { version: 1, name: 'ok', sql: 'create table jba_probe (id int)' },
      { version: 2, name: 'bad', sql: 'select * from table_that_does_not_exist' },
    ]
    await expect(migrate(conn.db, { migrations: broken })).rejects.toThrow()
    expect(await tableExists('jba_probe')).toBe(false)
    expect(await schemaVersion(conn.db)).toBe(0)
  })

  it('refuses a database that is newer than the library', async () => {
    await migrate(conn.db)
    await conn.db.execute(
      sql`insert into jba_migrations (version, name) values (99, 'from-the-future')`,
    )
    await expect(migrate(conn.db)).rejects.toThrow(ConfigError)
    await expect(migrate(conn.db)).rejects.toThrow(/upgrade the library/)
  })

  it('rejects migrations that are not numbered 1, 2, 3...', async () => {
    await expect(
      migrate(conn.db, { migrations: [{ version: 2, name: 'x', sql: 'select 1' }] }),
    ).rejects.toThrow(ConfigError)
  })

  it('keeps the bundled SQL identical to migrations/*.sql', async () => {
    const { readFileSync } = await import('node:fs')
    for (const migration of migrations) {
      const file = new URL(
        `../../migrations/${String(migration.version).padStart(4, '0')}_${migration.name}.sql`,
        import.meta.url,
      )
      expect(migration.sql).toBe(readFileSync(file, 'utf8'))
    }
  })
})

describe('schema drift (SQL vs Drizzle definitions)', () => {
  let database: Awaited<ReturnType<typeof createDatabase>>
  let conn: Conn

  beforeEach(async () => {
    database = await createDatabase(inject('adminUrl'))
    conn = connect(database.url)
    await migrate(conn.db)
  })

  afterEach(async () => {
    await conn.close()
    await database.drop()
  })

  // Drizzle SQL type -> information_schema udt_name
  const UDT: Record<string, string> = {
    uuid: 'uuid',
    citext: 'citext',
    text: 'text',
    boolean: 'bool',
    'timestamp with time zone': 'timestamptz',
    smallint: 'int2',
    bigint: 'int8',
    jsonb: 'jsonb',
    bytea: 'bytea',
    inet: 'inet',
    'text[]': '_text',
  }

  it.each(Object.values(jbaTables).map((table) => [getTableConfig(table).name, table] as const))(
    '%s has exactly the columns, types and nullability Drizzle expects',
    async (name, table) => {
      const rows = await conn.client<
        { column_name: string; udt_name: string; is_nullable: string }[]
      >`
        select column_name, udt_name, is_nullable from information_schema.columns
        where table_schema = 'public' and table_name = ${name}`
      const actual = new Map(rows.map((row) => [row.column_name, row]))
      const expected = getTableConfig(table).columns

      expect([...actual.keys()].sort()).toEqual(expected.map((column) => column.name).sort())
      for (const column of expected) {
        const row = actual.get(column.name)!
        expect(row.udt_name, `${name}.${column.name} type`).toBe(UDT[column.getSQLType()])
        expect(row.is_nullable === 'NO', `${name}.${column.name} NOT NULL`).toBe(column.notNull)
      }
    },
  )
})
