import { describe, expect, it, vi } from 'vitest'
import { AuthError } from '../../src/core/errors'
import {
  createArgon2Hasher,
  createPasswordVerifier,
  type PasswordHasher,
} from '../../src/password/hasher'
import { checkBreachedPassword } from '../../src/password/breached'
import { normalizePassword, preparePassword, prepareForVerify } from '../../src/password/policy'

const policy = { minLength: 10, maxLength: 128 }
const fast = { memoryCost: 8192, timeCost: 1, parallelism: 1 }

describe('argon2 hasher', () => {
  it('produces argon2id hashes that verify only the right password', async () => {
    const hasher = await createArgon2Hasher(fast)
    const hash = await hasher.hash('correct horse battery')
    expect(hash.startsWith('$argon2id$')).toBe(true)
    expect(await hasher.verify(hash, 'correct horse battery')).toBe(true)
    expect(await hasher.verify(hash, 'wrong')).toBe(false)
    expect(await hasher.hash('same')).not.toBe(await hasher.hash('same')) // random salt
  })

  it('never throws on garbage hashes', async () => {
    const hasher = await createArgon2Hasher(fast)
    expect(await hasher.verify('not-a-hash', 'x')).toBe(false)
    expect(await hasher.verify('', 'x')).toBe(false)
  })

  it('flags hashes made with weaker parameters for rehashing', async () => {
    const weak = await createArgon2Hasher({ memoryCost: 8192, timeCost: 1, parallelism: 1 })
    const strong = await createArgon2Hasher({ memoryCost: 16384, timeCost: 2, parallelism: 1 })
    const oldHash = await weak.hash('pw')
    expect(weak.needsRehash(oldHash)).toBe(false)
    expect(strong.needsRehash(oldHash)).toBe(true)
    expect(strong.needsRehash(await strong.hash('pw'))).toBe(false)
    expect(strong.needsRehash('garbage')).toBe(true)
  })

  it('uses the OWASP minimum parameters by default', async () => {
    const hasher = await createArgon2Hasher()
    expect((await hasher.hash('pw')).includes('m=19456,t=2,p=1')).toBe(true)
  })
})

describe('password verifier', () => {
  const fakeHasher = () => {
    const calls = { hash: 0, verify: [] as string[] }
    const hasher: PasswordHasher = {
      hash: async () => (calls.hash++, 'dummy-hash'),
      verify: async (hash, password) => (
        calls.verify.push(hash),
        hash === 'real-hash' && password === 'right'
      ),
      needsRehash: () => false,
    }
    return { hasher, calls }
  }

  it('verifies against the stored hash', async () => {
    const { hasher } = fakeHasher()
    const verifier = createPasswordVerifier(hasher, policy)
    expect(await verifier.verify('real-hash', 'right')).toBe(true)
    expect(await verifier.verify('real-hash', 'wrong')).toBe(false)
  })

  it('does equal work and returns false when the user or password is missing', async () => {
    const { hasher, calls } = fakeHasher()
    const verifier = createPasswordVerifier(hasher, policy)
    expect(await verifier.verify(null, 'anything')).toBe(false)
    expect(await verifier.verify(null, 'right')).toBe(false)
    expect(calls.verify).toEqual(['dummy-hash', 'dummy-hash']) // a real verify ran each time
    expect(calls.hash).toBe(1) // the dummy hash is built once
  })
})

describe('password policy', () => {
  it('accepts a long enough password and normalizes it', () => {
    expect(preparePassword('correct horse', policy)).toBe('correct horse')
  })

  it('counts code points, not UTF-16 units', () => {
    expect(() => preparePassword('😀'.repeat(9), policy)).toThrow(AuthError)
    expect(preparePassword('😀'.repeat(10), policy)).toBe('😀'.repeat(10))
  })

  it.each([
    ['too short', 'short', 'too_short'],
    ['blank', ' '.repeat(20), 'blank'],
    ['too long', 'a'.repeat(129), 'too_long'],
  ])('rejects a %s password', (_name, password, reason) => {
    try {
      preparePassword(password, policy)
      expect.unreachable()
    } catch (error) {
      expect(error).toMatchObject({
        code: 'WEAK_PASSWORD',
        details: expect.objectContaining({ reason }),
      })
    }
  })

  it('treats composed and decomposed accents as the same password (NFKC)', () => {
    const composed = 'café-au-lait-1'
    const decomposed = 'café-au-lait-1'
    expect(composed).not.toBe(decomposed)
    expect(normalizePassword(composed)).toBe(normalizePassword(decomposed))
    expect(prepareForVerify(decomposed, policy)).toBe(prepareForVerify(composed, policy))
  })

  it('caps the length at sign-in without revealing the minimum', () => {
    expect(prepareForVerify('x', policy)).toBe('x')
    expect(() => prepareForVerify('a'.repeat(1_000_000), policy)).toThrow(
      expect.objectContaining({ code: 'INVALID_CREDENTIALS' }),
    )
  })
})

describe('checkBreachedPassword', () => {
  // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
  const SUFFIX = '1E4C9B93F3F0682250B6CF8331B7EE68FD8'
  const reply = (body: string, status = 200) => vi.fn(async () => new Response(body, { status }))

  it('reports a password found with a positive count and sends only the 5-char prefix', async () => {
    const fetchMock = reply(`0018A45C4D1DEF81644B54AB7F969B88D65:1\n${SUFFIX}:10434004\nFFFF:2`)
    expect(await checkBreachedPassword('password', { fetch: fetchMock })).toBe('breached')
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('https://api.pwnedpasswords.com/range/5BAA6')
    expect(url).not.toContain(SUFFIX)
    expect((init.headers as Record<string, string>)['Add-Padding']).toBe('true')
  })

  it('reports ok when absent, and ignores padding rows with count 0', async () => {
    expect(await checkBreachedPassword('password', { fetch: reply('AAAA:3\nBBBB:1') })).toBe('ok')
    expect(await checkBreachedPassword('password', { fetch: reply(`${SUFFIX}:0\r\nAAAA:3`) })).toBe(
      'ok',
    )
  })

  it('handles CRLF line endings', async () => {
    expect(
      await checkBreachedPassword('password', { fetch: reply(`AAAA:1\r\n${SUFFIX}:5\r\n`) }),
    ).toBe('breached')
  })

  it('fails open on HTTP errors, network errors and timeouts, without leaking the password', async () => {
    const reasons: string[] = []
    const onUnavailable = (reason: string) => reasons.push(reason)
    expect(await checkBreachedPassword('password', { fetch: reply('', 503), onUnavailable })).toBe(
      'unknown',
    )
    expect(
      await checkBreachedPassword('password', {
        fetch: vi.fn(async () => {
          throw new Error('offline')
        }),
        onUnavailable,
      }),
    ).toBe('unknown')
    const hanging = vi.fn(
      (_url: string, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) =>
          init?.signal?.addEventListener('abort', () => reject(new Error('aborted'))),
        ),
    )
    expect(
      await checkBreachedPassword('password', {
        fetch: hanging as unknown as typeof fetch,
        timeoutMs: 20,
        onUnavailable,
      }),
    ).toBe('unknown')
    expect(reasons).toHaveLength(3)
    expect(reasons.join()).not.toContain('password')
  })
})
