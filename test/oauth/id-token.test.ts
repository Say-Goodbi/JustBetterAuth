import { SignJWT } from 'jose'
import { describe, expect, it } from 'vitest'
import { AuthError } from '../../src/core/errors'
import { bytesToBase64Url, utf8 } from '../../src/crypto/encoding'
import { verifyIdToken } from '../../src/oauth/id-token'
import { makeProvider } from './fixtures'
import { ISSUER, makeIdp, unsigned } from './idp'

const reasonOf = async (promise: Promise<unknown>) => {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  )
  expect(error).toBeInstanceOf(AuthError)
  expect((error as AuthError).code).toBe('ID_TOKEN_INVALID')
  return (error as AuthError).details?.reason
}

describe('verifyIdToken: accepted', () => {
  it('returns the claims of a correctly signed token', async () => {
    const idp = await makeIdp()
    const claims = await verifyIdToken(idp.input(await idp.sign({ email: 'a@b.co' })))
    expect(claims).toMatchObject({ sub: 'user-1', iss: ISSUER, email: 'a@b.co' })
  })

  it('accepts an audience list that includes the client when azp names it', async () => {
    const idp = await makeIdp()
    const token = await idp.sign({ aud: ['client-1', 'other'], azp: 'client-1' })
    await expect(verifyIdToken(idp.input(token))).resolves.toBeDefined()
  })

  it('accepts clock skew up to 60 seconds and no more', async () => {
    const idp = await makeIdp()
    const now = Math.floor(idp.clock.now().getTime() / 1000)
    await expect(verifyIdToken(idp.input(await idp.sign({ exp: now - 30 })))).resolves.toBeDefined()
    expect(await reasonOf(verifyIdToken(idp.input(await idp.sign({ exp: now - 90 }))))).toBe(
      'claims',
    )
    await expect(
      verifyIdToken(idp.input(await idp.sign({ iat: now + 30, nbf: now + 30 }))),
    ).resolves.toBeDefined()
  })

  it('accepts an issuer rule given as a function (Microsoft style)', async () => {
    const idp = await makeIdp()
    const provider = makeProvider({
      identity: {
        kind: 'oidc',
        jwksUri: 'https://idp.example/jwks',
        algorithms: ['RS256'],
        issuer: (claims) => claims.iss === `https://login.example/${String(claims.tid)}/v2.0`,
      },
    })
    const good = await idp.sign({ iss: 'https://login.example/t-1/v2.0', tid: 't-1' })
    await expect(verifyIdToken({ ...idp.input(good), provider })).resolves.toBeDefined()
    const bad = await idp.sign({ iss: 'https://login.example/t-2/v2.0', tid: 't-1' })
    expect(await reasonOf(verifyIdToken({ ...idp.input(bad), provider }))).toBe('issuer')
  })
})

describe('verifyIdToken: rejected (security matrix S4)', () => {
  it('wrong or missing nonce', async () => {
    const idp = await makeIdp()
    expect(await reasonOf(verifyIdToken(idp.input(await idp.sign({ nonce: 'other' }))))).toBe(
      'nonce',
    )
    expect(await reasonOf(verifyIdToken(idp.input(await idp.sign({ nonce: undefined }))))).toBe(
      'nonce',
    )
    expect(await reasonOf(verifyIdToken(idp.input(await idp.sign({ nonce: 5 }))))).toBe('nonce')
  })

  it('wrong audience, and an audience list without azp', async () => {
    const idp = await makeIdp()
    expect(await reasonOf(verifyIdToken(idp.input(await idp.sign({ aud: 'someone-else' }))))).toBe(
      'claims',
    )
    expect(
      await reasonOf(verifyIdToken(idp.input(await idp.sign({ aud: ['client-1', 'other'] })))),
    ).toBe('claims')
    expect(
      await reasonOf(
        verifyIdToken(idp.input(await idp.sign({ aud: ['client-1', 'other'], azp: 'other' }))),
      ),
    ).toBe('claims')
  })

  it('wrong or missing issuer', async () => {
    const idp = await makeIdp()
    expect(
      await reasonOf(verifyIdToken(idp.input(await idp.sign({ iss: 'https://evil.example' })))),
    ).toBe('issuer')
    expect(await reasonOf(verifyIdToken(idp.input(await idp.sign({ iss: undefined }))))).toBe(
      'claims',
    )
  })

  it('expired, not yet valid, issued in the future, no expiry', async () => {
    const idp = await makeIdp()
    const now = Math.floor(idp.clock.now().getTime() / 1000)
    expect(await reasonOf(verifyIdToken(idp.input(await idp.sign({ exp: now - 600 }))))).toBe(
      'claims',
    )
    expect(await reasonOf(verifyIdToken(idp.input(await idp.sign({ nbf: now + 600 }))))).toBe(
      'claims',
    )
    expect(await reasonOf(verifyIdToken(idp.input(await idp.sign({ iat: now + 600 }))))).toBe(
      'claims',
    )
    expect(await reasonOf(verifyIdToken(idp.input(await idp.sign({ exp: undefined }))))).toBe(
      'claims',
    )
  })

  it('missing, empty or absurdly long subject', async () => {
    const idp = await makeIdp()
    for (const sub of [undefined, '', 'x'.repeat(256), 5]) {
      expect(await reasonOf(verifyIdToken(idp.input(await idp.sign({ sub })))), String(sub)).toBe(
        'claims',
      )
    }
  })

  it('alg none, whatever the provider lists', async () => {
    const idp = await makeIdp()
    const now = Math.floor(idp.clock.now().getTime() / 1000)
    const token = unsigned({
      iss: ISSUER,
      sub: 'user-1',
      aud: 'client-1',
      exp: now + 300,
      nonce: 'nonce-1',
    })
    expect(await reasonOf(verifyIdToken(idp.input(token)))).toBe('algorithm')
  })

  it('an HMAC token signed with the public key as the secret (algorithm confusion)', async () => {
    const idp = await makeIdp()
    const now = Math.floor(idp.clock.now().getTime() / 1000)
    const secret = utf8(JSON.stringify((await idp.jwks.get('https://idp.example/jwks')).keys[0]))
    const forged = await new SignJWT({
      iss: ISSUER,
      sub: 'victim',
      aud: 'client-1',
      exp: now + 300,
      nonce: 'nonce-1',
    })
      .setProtectedHeader({ alg: 'HS256', kid: 'key-1' })
      .sign(secret)
    expect(await reasonOf(verifyIdToken(idp.input(forged)))).toBe('algorithm')
  })

  it('an algorithm the provider does not declare, even with a valid signature', async () => {
    const idp = await makeIdp('ES256')
    expect(await reasonOf(verifyIdToken(idp.input(await idp.sign())))).toBe('algorithm')
  })

  it('a tampered payload and a token signed by an unknown key', async () => {
    const idp = await makeIdp()
    const token = await idp.sign()
    const [h, , s] = token.split('.')
    const forgedPayload = bytesToBase64Url(
      utf8(
        JSON.stringify({
          iss: ISSUER,
          sub: 'admin',
          aud: 'client-1',
          exp: 9999999999,
          nonce: 'nonce-1',
        }),
      ),
    )
    expect(await reasonOf(verifyIdToken(idp.input(`${h}.${forgedPayload}.${s}`)))).toBe('signature')

    const other = await makeIdp()
    expect(await reasonOf(verifyIdToken(idp.input(await other.sign())))).toBe('signature')
  })

  it('garbage', async () => {
    const idp = await makeIdp()
    for (const junk of ['', 'a.b.c', 'not a jwt', '....', 'eyJhbGciOiJSUzI1NiJ9.e30.']) {
      expect(await reasonOf(verifyIdToken(idp.input(junk))), junk).toMatch(
        /malformed|algorithm|signature/,
      )
    }
  })

  it('never puts the token or its claims into the error', async () => {
    const idp = await makeIdp()
    const token = await idp.sign({ nonce: 'wrong', email: 'secret@victim.example' })
    const error = await verifyIdToken(idp.input(token)).catch((e: unknown) => e as AuthError)
    expect(JSON.stringify(error)).not.toContain('secret@victim')
    expect(String(error)).not.toContain(token)
  })
})

describe('verifyIdToken: at_hash', () => {
  it('is checked when present and an access token is given', async () => {
    const idp = await makeIdp()
    const accessToken = 'access-token-value'
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(accessToken)))
    const atHash = bytesToBase64Url(digest.slice(0, 16))
    await expect(
      verifyIdToken(idp.input(await idp.sign({ at_hash: atHash }), { accessToken })),
    ).resolves.toBeDefined()
    expect(
      await reasonOf(
        verifyIdToken(idp.input(await idp.sign({ at_hash: atHash }), { accessToken: 'other' })),
      ),
    ).toBe('at_hash')
    await expect(
      verifyIdToken(idp.input(await idp.sign({ at_hash: 'whatever' }))),
    ).resolves.toBeDefined() // no access token to compare
  })
})

describe('verifyIdToken: keys', () => {
  it('fetches the key set once and serves later tokens from the cache', async () => {
    const idp = await makeIdp()
    await verifyIdToken(idp.input(await idp.sign()))
    await verifyIdToken(idp.input(await idp.sign()))
    expect(idp.fetches).toHaveLength(1)
  })

  it('refetches once when the provider rotated its keys, then accepts the new key', async () => {
    const idp = await makeIdp()
    await verifyIdToken(idp.input(await idp.sign()))
    await idp.addKey('key-2')
    await expect(
      verifyIdToken(idp.input(await idp.sign({}, { kid: 'key-2' }))),
    ).resolves.toBeDefined()
    expect(idp.fetches).toHaveLength(2)
  })

  it('does not refetch more than once a minute for tokens with made-up key ids', async () => {
    const idp = await makeIdp()
    await verifyIdToken(idp.input(await idp.sign()))
    const forged = await idp.sign({}, { kid: 'ghost' })
    for (let i = 0; i < 5; i++) {
      expect(await reasonOf(verifyIdToken(idp.input(forged)))).toBe('signature')
    }
    expect(idp.fetches.length).toBeLessThanOrEqual(2)
  })

  it('reports an unreachable key set as the provider being unavailable, not as a bad token', async () => {
    const idp = await makeIdp()
    idp.setFailing(true)
    const error = await verifyIdToken(idp.input(await idp.sign())).catch(
      (e: unknown) => e as AuthError,
    )
    expect(error.code).toBe('PROVIDER_UNAVAILABLE')
  })
})
