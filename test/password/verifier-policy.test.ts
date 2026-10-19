import { describe, expect, it } from 'vitest'
import { createPasswordVerifier, type PasswordHasher } from '../../src/password/hasher'

// Final review, Important finding 7: the verifier is the one place a handler cannot skip, so it
// must apply the sign-in rules itself (NFKC normalization and the length cap).
const policy = { minLength: 10, maxLength: 128 }

function recordingHasher() {
  const seen: string[] = []
  let hashCalls = 0
  const hasher: PasswordHasher = {
    hash: async () => (hashCalls++, 'dummy-hash'),
    verify: async (_hash, password) => (seen.push(password), true),
    needsRehash: () => false,
  }
  return { hasher, seen, hashCalls: () => hashCalls }
}

describe('password verifier applies the sign-in rules itself', () => {
  it('hands the hasher the NFKC-normalized password', async () => {
    const { hasher, seen } = recordingHasher()
    const verifier = createPasswordVerifier(hasher, policy)
    const composed = 'café-au-lait-1'
    const decomposed = 'café-au-lait-1'
    await verifier.verify('some-hash', decomposed)
    await verifier.verify('some-hash', composed)
    expect(seen).toEqual([composed, composed])
  })

  it('refuses an enormous password before any hashing, for known and unknown users alike', async () => {
    const { hasher, seen, hashCalls } = recordingHasher()
    const verifier = createPasswordVerifier(hasher, policy)
    const huge = 'a'.repeat(1_000_000)
    await expect(verifier.verify('some-hash', huge)).rejects.toMatchObject({
      code: 'INVALID_CREDENTIALS',
    })
    await expect(verifier.verify(null, huge)).rejects.toMatchObject({ code: 'INVALID_CREDENTIALS' })
    expect(seen).toEqual([])
    expect(hashCalls()).toBe(0)
  })

  it('still accepts a password at exactly the maximum length', async () => {
    const { hasher, seen } = recordingHasher()
    const verifier = createPasswordVerifier(hasher, policy)
    await verifier.verify('some-hash', 'a'.repeat(128))
    expect(seen).toHaveLength(1)
  })

  it('does not reveal the minimum length: a short password is verified like any other', async () => {
    const { hasher, seen } = recordingHasher()
    const verifier = createPasswordVerifier(hasher, policy)
    await verifier.verify('some-hash', 'x')
    expect(seen).toEqual(['x'])
  })
})
