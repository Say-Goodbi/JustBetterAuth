import { describe, expect, it } from 'vitest'
import { createMemoryKv } from '../../src/adapters/memory'
import {
  claimAttempt,
  createChallenge,
  MFA_CHALLENGE_TTL_MS,
  MFA_MAX_ATTEMPTS,
  readChallenge,
  takeChallenge,
} from '../../src/auth/mfa-challenge'
import { resolveConfig } from '../../src/core/config'
import { ConfigError } from '../../src/core/errors'
import { createFakeClock } from '../../src/testing'

const setup = () => {
  const clock = createFakeClock()
  return { clock, kv: createMemoryKv({ now: clock.now }) }
}

describe('MFA challenges', () => {
  it('create, read and take once', async () => {
    const { kv, clock } = setup()
    const id = await createChallenge(kv, { userId: 'u-1', method: 'password' }, clock.now())
    expect(id).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(await readChallenge(kv, id)).toMatchObject({ userId: 'u-1', method: 'password' })
    expect(await takeChallenge(kv, id)).toMatchObject({ userId: 'u-1' })
    expect(await takeChallenge(kv, id)).toBeNull()
    expect(await readChallenge(kv, id)).toBeNull()
  })

  it('only one of ten simultaneous takers gets it', async () => {
    const { kv, clock } = setup()
    const id = await createChallenge(kv, { userId: 'u-1', method: 'password' }, clock.now())
    const results = await Promise.all(Array.from({ length: 10 }, () => takeChallenge(kv, id)))
    expect(results.filter(Boolean)).toHaveLength(1)
  })

  it('expires after five minutes', async () => {
    const { kv, clock } = setup()
    const id = await createChallenge(kv, { userId: 'u-1', method: 'password' }, clock.now())
    clock.advance(MFA_CHALLENGE_TTL_MS + 1000)
    expect(await readChallenge(kv, id)).toBeNull()
  })

  it('gives out five attempts, flags the fifth as the last, and dies after', async () => {
    const { kv, clock } = setup()
    const id = await createChallenge(kv, { userId: 'u-1', method: 'password' }, clock.now())
    for (let i = 1; i < MFA_MAX_ATTEMPTS; i++)
      expect(await claimAttempt(kv, id)).toEqual({ last: false })
    expect(await claimAttempt(kv, id)).toEqual({ last: true })
    expect(await readChallenge(kv, id)).not.toBeNull()
    expect(await claimAttempt(kv, id)).toBeNull()
    expect(await readChallenge(kv, id)).toBeNull()
  })

  it('answers sent all at once get no more than five attempts between them', async () => {
    const { kv, clock } = setup()
    const id = await createChallenge(kv, { userId: 'u-1', method: 'password' }, clock.now())
    const claims = await Promise.all(Array.from({ length: 10 }, () => claimAttempt(kv, id)))
    expect(claims.filter((claim) => claim !== null)).toHaveLength(MFA_MAX_ATTEMPTS)
  })

  it('ignores ids that are not what we issue, without touching the store', async () => {
    const { kv } = setup()
    for (const id of ['', 'short', 'x'.repeat(200), '../../etc', 'a b c d e f g h i j k l']) {
      expect(await readChallenge(kv, id)).toBeNull()
      expect(await takeChallenge(kv, id)).toBeNull()
    }
  })

  it('treats a corrupted record as no challenge', async () => {
    const { kv } = setup()
    const id = 'a'.repeat(43)
    await kv.set(`mfa:${id}`, '{nope', 60_000)
    expect(await readChallenge(kv, id)).toBeNull()
    await kv.set(`mfa:${id}`, JSON.stringify({ userId: 1 }), 60_000)
    expect(await takeChallenge(kv, id)).toBeNull()
  })
})

describe('two-factor configuration', () => {
  const base = {
    baseUrl: 'https://app.example.com:8443',
    vault: { keys: { 1: Buffer.alloc(32, 1).toString('base64') }, activeKeyVersion: 1 },
  }

  it('defaults: the issuer is the host, provider sign-ins ask for MFA, the challenge page is /two-factor', () => {
    const config = resolveConfig(base)
    expect(config.twoFactor).toEqual({
      issuer: 'app.example.com:8443',
      applyToOAuthSignIn: true,
      challengeTtlSeconds: 300,
      enabled: true,
      backupCodeCount: 10,
    })
    expect(config.pages.twoFactor).toBe('/two-factor')
  })

  it('accepts an issuer and the OAuth option, and validates them', () => {
    expect(
      resolveConfig({ ...base, twoFactor: { issuer: 'Dashboard', applyToOAuthSignIn: false } })
        .twoFactor,
    ).toMatchObject({ issuer: 'Dashboard', applyToOAuthSignIn: false })
    for (const twoFactor of [
      { issuer: '' },
      { issuer: 'x'.repeat(101) },
      { applyToOAuthSignIn: 'yes' },
      { unknown: 1 },
    ]) {
      expect(() => resolveConfig({ ...base, twoFactor }), JSON.stringify(twoFactor)).toThrow(
        ConfigError,
      )
    }
    expect(() => resolveConfig({ ...base, pages: { twoFactor: '//evil' } })).toThrow(ConfigError)
  })
})
