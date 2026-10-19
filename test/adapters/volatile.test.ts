import { describe, expect, it } from 'vitest'
import { createMemoryKv, createMemoryStorage } from '../../src/adapters/memory'

describe('in-memory adapters', () => {
  it('report that they lose their data on restart, so createAuth can refuse them in production', () => {
    expect(createMemoryKv().volatile).toBe(true)
    expect(createMemoryStorage().volatile).toBe(true)
  })
})
