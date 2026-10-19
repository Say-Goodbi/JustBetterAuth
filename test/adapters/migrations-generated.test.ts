import { execFileSync } from 'node:child_process'
import { describe, expect, it } from 'vitest'
import { migrations } from '../../src/adapters/drizzle/migrations.generated'

describe('migrations', () => {
  it('has the generated TypeScript in sync with migrations/*.sql (run `pnpm --filter justbetterauth gen:migrations`)', () => {
    const script = new URL('../../scripts/generate-migrations.mjs', import.meta.url)
    expect(() =>
      execFileSync(process.execPath, [script.pathname, '--check'], { stdio: 'pipe' }),
    ).not.toThrow()
  })

  it('numbers its migrations 1, 2, 3... with unique names', () => {
    expect(migrations.map((migration) => migration.version)).toEqual(
      migrations.map((_, index) => index + 1),
    )
    expect(new Set(migrations.map((migration) => migration.name)).size).toBe(migrations.length)
  })

  it('never contains a statement that would silently destroy data', () => {
    for (const migration of migrations) {
      expect(migration.sql, migration.name).not.toMatch(
        /\b(drop\s+table|truncate|delete\s+from)\b/i,
      )
    }
  })
})
