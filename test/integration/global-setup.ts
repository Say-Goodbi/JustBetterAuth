import { randomBytes } from 'node:crypto'
import { Redis } from 'ioredis'
import postgres from 'postgres'
import type { TestProject } from 'vitest/node'
import { assertSafeTestTargets } from './guards'

declare module 'vitest' {
  export interface ProvidedContext {
    /** Admin connection (to create more throwaway databases). */
    adminUrl: string
    /** The run's own empty database. */
    databaseUrl: string
    redisUrl: string
  }
}

const HINT =
  'Start Postgres 17 and Redis 8, then set TEST_DATABASE_URL and TEST_REDIS_URL (see .github/workflows/ci.yml)'

/**
 * Creates a throwaway database for this run (never the development one) and checks that Redis
 * is reachable. The tests flush Redis, so only logical database 15 is ever accepted.
 */
export default async function setup(project: TestProject) {
  const adminUrl =
    process.env.TEST_DATABASE_URL ?? 'postgres://dashboard:dashboard@127.0.0.1:55432/dashboard'
  const redisUrl = process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:56379/15'

  // Refuse before any connection is made: see guards.ts.
  assertSafeTestTargets({ adminUrl, redisUrl, allowRemote: process.env.TEST_ALLOW_REMOTE === '1' })

  const databaseName = `jba_test_${randomBytes(6).toString('hex')}`
  const admin = postgres(adminUrl, { max: 1, onnotice: () => {} })
  try {
    await admin`select 1`
  } catch (error) {
    await admin.end({ timeout: 1 })
    throw new Error(
      `Cannot reach Postgres at ${new URL(adminUrl).host}: ${(error as Error).message}\n${HINT}`,
    )
  }
  try {
    await admin.unsafe(`create database ${databaseName}`)
  } catch (error) {
    await admin.end({ timeout: 1 })
    throw new Error(
      `Postgres is reachable but the test database could not be created (does the user have CREATEDB?): ${(error as Error).message}`,
    )
  }

  const redis = new Redis(redisUrl, {
    lazyConnect: true,
    maxRetriesPerRequest: 1,
    retryStrategy: () => null,
  })
  try {
    await redis.connect()
    await redis.ping()
    // The URL was checked above; also check what the client actually selected.
    if (redis.options.db !== 15) {
      throw new Error(`the Redis client selected logical database ${redis.options.db}, not 15`)
    }
  } catch (error) {
    await admin
      .unsafe(`drop database if exists ${databaseName} with (force)`)
      .catch(() => undefined)
    await admin.end({ timeout: 1 })
    throw new Error(
      `Cannot reach Redis at ${new URL(redisUrl).host}: ${(error as Error).message}\n${HINT}`,
    )
  } finally {
    redis.disconnect()
  }

  const url = new URL(adminUrl)
  url.pathname = `/${databaseName}`
  project.provide('adminUrl', adminUrl)
  project.provide('databaseUrl', url.toString())
  project.provide('redisUrl', redisUrl)

  return async () => {
    await admin.unsafe(`drop database if exists ${databaseName} with (force)`)
    await admin.end({ timeout: 5 })
  }
}
