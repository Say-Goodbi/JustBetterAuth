import { getTableName } from 'drizzle-orm'
import { getTableConfig } from 'drizzle-orm/pg-core'
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest'
import { migrate } from '../../src/adapters/drizzle/migrate'
import { jbaTables } from '../../src/adapters/drizzle/schema'
import { connect, createDatabase } from './helpers'

// Final review, Important finding 4: the first drift test only compared column names, types and
// NOT NULL. These compare what protects the data: unique constraints and indexes (including the
// partial index that enforces "one sign-in identity per provider"), foreign keys and their ON
// DELETE behaviour, defaults, and CHECK constraints. Names of unnamed constraints differ between
// Postgres and Drizzle, so uniques and indexes are compared by what they cover, not by name.
type Conn = ReturnType<typeof connect>
let database: Awaited<ReturnType<typeof createDatabase>>
let conn: Conn

beforeAll(async () => {
  database = await createDatabase(inject('adminUrl'))
  conn = connect(database.url)
  await migrate(conn.db)
})

afterAll(async () => {
  await conn.close()
  await database.drop()
})

const ON_DELETE: Record<string, string> = {
  a: 'no action',
  r: 'restrict',
  c: 'cascade',
  n: 'set null',
  d: 'set default',
}

const tables = Object.values(jbaTables).map((table) => [getTableName(table), table] as const)

describe.each(tables)('schema drift: %s', (name, table) => {
  const config = getTableConfig(table)

  it('has the same primary key, unique constraints and indexes', async () => {
    const rows = await conn.client<
      { primary: boolean; uniq: boolean; partial: boolean; cols: string[] }[]
    >`
      select i.indisprimary as primary, i.indisunique as uniq, i.indpred is not null as partial,
        array(
          select a.attname from unnest(i.indkey) with ordinality k(attnum, ord)
          join pg_attribute a on a.attrelid = t.oid and a.attnum = k.attnum
          order by k.ord) as cols
      from pg_index i
      join pg_class t on t.oid = i.indrelid
      join pg_namespace n on n.oid = t.relnamespace
      where n.nspname = 'public' and t.relname = ${name}`
    const actual = rows
      .map(
        (row) =>
          `${row.primary ? 'pk' : row.uniq ? 'unique' : 'index'}${row.partial ? '-partial' : ''}:${row.cols.join(',')}`,
      )
      .sort()

    const expected: string[] = []
    for (const column of config.columns) {
      if (column.primary) expected.push(`pk:${column.name}`)
      else if (column.isUnique) expected.push(`unique:${column.name}`)
    }
    for (const unique of config.uniqueConstraints) {
      expected.push(`unique:${unique.columns.map((column) => column.name).join(',')}`)
    }
    for (const index of config.indexes) {
      const names = index.config.columns.map((column) => (column as { name: string }).name)
      expected.push(
        `${index.config.unique ? 'unique' : 'index'}${index.config.where ? '-partial' : ''}:${names.join(',')}`,
      )
    }
    expect(actual).toEqual(expected.sort())
  })

  it('has the same foreign keys and ON DELETE behaviour', async () => {
    const rows = await conn.client<
      { col: string; foreign_table: string; foreign_col: string; on_delete: string }[]
    >`
      select a.attname as col, ft.relname as foreign_table, fa.attname as foreign_col, c.confdeltype as on_delete
      from pg_constraint c
      join pg_class t on t.oid = c.conrelid
      join pg_namespace n on n.oid = t.relnamespace
      join pg_class ft on ft.oid = c.confrelid
      cross join lateral unnest(c.conkey, c.confkey) as k(attnum, fattnum)
      join pg_attribute a on a.attrelid = c.conrelid and a.attnum = k.attnum
      join pg_attribute fa on fa.attrelid = c.confrelid and fa.attnum = k.fattnum
      where c.contype = 'f' and n.nspname = 'public' and t.relname = ${name}`
    const actual = rows
      .map(
        (row) => `${row.col}->${row.foreign_table}.${row.foreign_col}:${ON_DELETE[row.on_delete]}`,
      )
      .sort()
    const expected = config.foreignKeys
      .map((fk) => {
        const reference = fk.reference()
        return `${reference.columns[0]!.name}->${getTableName(reference.foreignTable)}.${reference.foreignColumns[0]!.name}:${fk.onDelete ?? 'no action'}`
      })
      .sort()
    expect(actual).toEqual(expected)
  })

  it('has defaults on the same columns', async () => {
    const rows = await conn.client<{ column_name: string }[]>`
      select column_name from information_schema.columns
      where table_schema = 'public' and table_name = ${name} and column_default is not null`
    expect(rows.map((row) => row.column_name).sort()).toEqual(
      config.columns
        .filter((column) => column.hasDefault)
        .map((column) => column.name)
        .sort(),
    )
  })

  it('has the same named CHECK constraints', async () => {
    const rows = await conn.client<{ conname: string }[]>`
      select c.conname from pg_constraint c
      join pg_class t on t.oid = c.conrelid
      join pg_namespace n on n.oid = t.relnamespace
      where c.contype = 'c' and n.nspname = 'public' and t.relname = ${name}`
    expect(rows.map((row) => row.conname).sort()).toEqual(
      config.checks.map((check) => check.name).sort(),
    )
  })
})
