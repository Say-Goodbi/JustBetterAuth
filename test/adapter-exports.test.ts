import { describe, expect, it } from 'vitest'
import * as drizzle from '../src/adapters/drizzle'
import * as redis from '../src/adapters/redis'

// Guards the public surface of the optional adapter entry points.
describe('adapter exports', () => {
  it('/drizzle exposes the storage, the migrator and the tables', () => {
    expect(Object.keys(drizzle).sort()).toEqual([
      'drizzleStorage',
      'jbaAccount',
      'jbaSession',
      'jbaUser',
      'jbaVerification',
      'migrate',
      'schemaVersion',
    ])
  })

  it('/redis exposes redisKv', () => {
    expect(Object.keys(redis)).toEqual(['redisKv'])
  })
})
