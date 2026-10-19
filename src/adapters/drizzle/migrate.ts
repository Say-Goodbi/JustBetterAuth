import { sql } from 'drizzle-orm'
import { ConfigError } from '../../core/errors'
import { migrations as bundled, type Migration } from './migrations.generated'
import type { PgDb } from './types'

// Arbitrary constant: the advisory lock that serializes concurrent migrate() calls (two app
// instances booting together must not both try to create the tables).
const LOCK_KEY = 7233318

export interface MigrateResult {
  /** Versions applied by this call, in order. Empty when the schema was already current. */
  applied: number[]
  /** The schema version after the call. */
  version: number
}

// postgres.js returns the rows themselves, node-postgres returns `{ rows }`.
function rowsOf(result: unknown): Record<string, unknown>[] {
  return (Array.isArray(result) ? result : ((result as { rows?: unknown[] }).rows ?? [])) as Record<
    string,
    unknown
  >[]
}

function validate(list: readonly Migration[]): void {
  list.forEach((migration, index) => {
    if (migration.version !== index + 1) {
      throw new ConfigError(
        `migrations must be numbered 1, 2, 3... without gaps (found ${migration.version} at position ${index + 1})`,
      )
    }
  })
}

/**
 * Brings the database up to the schema this version of the library needs. Idempotent, safe to call
 * from several processes at once, and all-or-nothing (one transaction). Refuses to run against a
 * database that is NEWER than the library: an old build must not touch a schema it does not know.
 */
export async function migrate(
  db: PgDb,
  options: { migrations?: readonly Migration[] } = {},
): Promise<MigrateResult> {
  const list = options.migrations ?? bundled
  validate(list)

  return db.transaction(async (tx) => {
    await tx.execute(sql`select pg_advisory_xact_lock(${LOCK_KEY})`)
    await tx.execute(
      sql`create table if not exists jba_migrations (
        version integer primary key,
        name text not null,
        applied_at timestamptz not null default now()
      )`,
    )
    const done = new Set(
      rowsOf(await tx.execute(sql`select version from jba_migrations`)).map((row) =>
        Number(row.version),
      ),
    )

    const newest = Math.max(0, ...done)
    if (newest > list.length) {
      throw new ConfigError(
        `the database schema is at version ${newest} but this version of JustBetterAuth only knows up to ${list.length}; upgrade the library`,
      )
    }

    const applied: number[] = []
    for (const migration of list) {
      if (done.has(migration.version)) continue
      await tx.execute(sql.raw(migration.sql))
      await tx.execute(
        sql`insert into jba_migrations (version, name) values (${migration.version}, ${migration.name})`,
      )
      applied.push(migration.version)
    }
    return { applied, version: list.length }
  })
}

/** The schema version recorded in the database, or 0 when JustBetterAuth was never migrated. */
export async function schemaVersion(db: PgDb): Promise<number> {
  const exists = rowsOf(await db.execute(sql`select to_regclass('jba_migrations') as name`))[0]
    ?.name
  if (!exists) return 0
  const rows = rowsOf(
    await db.execute(sql`select coalesce(max(version), 0) as version from jba_migrations`),
  )
  return Number(rows[0]?.version ?? 0)
}
