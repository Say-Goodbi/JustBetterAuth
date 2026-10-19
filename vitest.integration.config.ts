import { defineConfig } from 'vitest/config'

// Integration tests run against REAL Postgres and Redis: TEST_DATABASE_URL, TEST_REDIS_URL (CI: .github/workflows/ci.yml).
//   pnpm test:integration
export default defineConfig({
  test: {
    include: ['test/integration/**/*.test.ts'],
    environment: 'node',
    globalSetup: ['test/integration/global-setup.ts'],
    // One shared throwaway database: files must not run in parallel.
    fileParallelism: false,
    testTimeout: 30_000,
    hookTimeout: 60_000,
  },
})
