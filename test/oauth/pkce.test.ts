import { describe, expect, it } from 'vitest'
import { challengeFor, createPkce } from '../../src/oauth/pkce'

describe('PKCE', () => {
  it('matches the RFC 7636 appendix B vector', async () => {
    expect(await challengeFor('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe(
      'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    )
  })

  it('creates a 43 character URL-safe verifier and its S256 challenge, fresh every time', async () => {
    const a = await createPkce()
    const b = await createPkce()
    expect(a.verifier).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(a.challenge).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(a.challenge).toBe(await challengeFor(a.verifier))
    expect(a.verifier).not.toBe(b.verifier)
  })
})
