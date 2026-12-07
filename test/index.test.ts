import { describe, expect, it } from 'vitest'
import * as api from '../src/index'
import * as memory from '../src/adapters/memory'
import * as providers from '../src/providers'
import * as testing from '../src/testing'

// Guards the public surface: adding or removing an export must be a deliberate change here.
describe('public exports', () => {
  it('exposes exactly the documented runtime API', () => {
    expect(Object.keys(api).sort()).toEqual(
      [
        'AuthError',
        'ConfigError',
        'RATE_RULE_NAMES',
        'StorageError',
        'UpstreamUnauthorized',
        'assertSameOrigin',
        'createArgon2Hasher',
        'createAuth',
        'createSealer',
        'defineAuthConfig',
        'errorResponse',
        'isAuthError',
        'normalizeEmail',
        'systemClock',
        'toAuthError',
      ].sort(),
    )
  })

  it('exposes the in-memory adapters from /memory', () => {
    expect(Object.keys(memory).sort()).toEqual(['createMemoryKv', 'createMemoryStorage'])
  })

  it('exposes the test helpers from /testing', () => {
    expect(Object.keys(testing).sort()).toEqual([
      'MOCK_ORIGIN',
      'T0',
      'createFakeClock',
      'createMockProvider',
      'makeAccount',
      'makeSession',
      'makeTwoFactor',
      'makeUser',
      'makeVerification',
      'minutes',
      'runKvConformance',
      'runStorageConformance',
      'uniqueHash',
    ])
  })

  it('exposes the provider factories from /providers', () => {
    expect(Object.keys(providers).sort()).toEqual([
      'github',
      'google',
      'linkedin',
      'microsoft',
      'oidc',
      'spotify',
    ])
  })

  it('does not import vitest from the main entry point', async () => {
    const source = await import('node:fs/promises').then((fs) =>
      fs.readFile(new URL('../src/index.ts', import.meta.url), 'utf8'),
    )
    expect(source).not.toMatch(/testing|vitest/)
  })
})
