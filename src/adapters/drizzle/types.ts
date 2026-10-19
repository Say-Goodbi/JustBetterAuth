import type { PgDatabase } from 'drizzle-orm/pg-core'

/**
 * A Drizzle Postgres database. **Tested with postgres.js** (`drizzle-orm/postgres-js`) only.
 *
 * Other drivers that support real transactions should work for `drizzleStorage` (it only uses the
 * query builder), but nothing else is verified: `migrate()` sends a multi-statement SQL string in
 * one `execute`, which a driver using the extended protocol (possibly PGlite) may reject, and HTTP
 * drivers without transactions (Neon over HTTP) cannot run `migrate()` or `transaction()` at all.
 * If you use another driver, run the integration suite against it before relying on it, or apply
 * `migrations/*.sql` with your own tool.
 */
export type PgDb = PgDatabase<any, any, any>
