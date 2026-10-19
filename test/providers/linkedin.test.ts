import { describe, expect, it } from 'vitest'
import { verifyIdToken } from '../../src/oauth/id-token'
import { identityOf } from '../../src/oauth/provider'
import { linkedin } from '../../src/providers'
import { makeIdp } from '../oauth/idp'

const provider = linkedin({ clientId: 'client-1', clientSecret: 'csecret' })
const ISSUER = 'https://www.linkedin.com/oauth'

describe('linkedin', () => {
  it('is sign-in only: openid profile email, no refresh', () => {
    expect(provider.authorization.defaultScopes).toEqual(['openid', 'profile', 'email'])
    expect(provider.refresh.supported).toBe(false)
    expect(provider.token.url).toBe('https://www.linkedin.com/oauth/v2/accessToken')
  })

  it('identifies by sub and trusts the email only when email_verified is true', () => {
    const claims = {
      sub: 'abc123',
      email: 'ada@example.com',
      email_verified: true,
      name: 'Ada',
      picture: 'https://media.licdn.com/a.jpg',
    }
    expect(identityOf(provider, claims)).toEqual({
      accountId: 'abc123',
      email: 'ada@example.com',
      emailVerified: true,
      name: 'Ada',
      image: 'https://media.licdn.com/a.jpg',
      profile: { picture: 'https://media.licdn.com/a.jpg' },
    })
    for (const verified of [false, 'true', 1, undefined]) {
      expect(provider.emailTrust({ ...claims, email_verified: verified }), String(verified)).toBe(
        false,
      )
    }
    expect(provider.emailTrust({ sub: 'x', email_verified: true })).toBe(false)
  })

  it('verifies an id_token from its own issuer and rejects another one', async () => {
    const idp = await makeIdp()
    const good = await idp.sign({ iss: ISSUER, aud: 'client-1' })
    await expect(verifyIdToken({ ...idp.input(good), provider })).resolves.toMatchObject({
      sub: 'user-1',
    })
    const bad = await idp.sign({ iss: 'https://evil.example', aud: 'client-1' })
    await expect(verifyIdToken({ ...idp.input(bad), provider })).rejects.toMatchObject({
      details: { reason: 'issuer' },
    })
  })

  it('revokes with the client credentials in the body', () => {
    const request = provider.revoke!.buildRequest('tok', 'access', provider)
    expect(Object.fromEntries(request.body as URLSearchParams)).toEqual({
      token: 'tok',
      client_id: 'client-1',
      client_secret: 'csecret',
    })
    expect(provider.revoke!.url).toBe('https://www.linkedin.com/oauth/v2/revoke')
  })
})
