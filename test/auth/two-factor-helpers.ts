import { base32Decode } from '../../src/twofactor/base32'
import { hotp, stepAt } from '../../src/twofactor/totp'
import { GOOD_PASSWORD, setup } from './helpers'

export type Tester = ReturnType<typeof setup>
export { GOOD_PASSWORD }

/** A verified password user, signed in; returns the session cookie. */
export async function signedIn(t: Tester, email = 'ada@example.com') {
  const user = await t.signUpVerified(email)
  const { response } = await t.call('POST', '/sign-in/email', {
    body: { email, password: GOOD_PASSWORD },
    ip: `198.51.100.${(email.length % 200) + 1}`,
  })
  return { user, cookie: t.cookieOf(response) }
}

/** The code an authenticator app shows `steps` time steps from now. */
export async function codeFor(t: Tester, secret: string, steps = 0) {
  return hotp(base32Decode(secret), stepAt(t.clock.now()) + steps)
}

/** Enables two-factor for a signed-in user. Returns the secret, the backup codes and the new cookie. */
export async function enableFor(t: Tester, cookie: string) {
  const enabled = await t.call('POST', '/two-factor/enable', {
    body: { password: GOOD_PASSWORD },
    cookie,
  })
  const secret = enabled.json.secret as string
  const confirmed = await t.call('POST', '/two-factor/confirm', {
    body: { code: await codeFor(t, secret) },
    cookie,
  })
  return {
    secret,
    backupCodes: confirmed.json.backupCodes as string[],
    cookie: t.cookieOf(confirmed.response),
    status: confirmed.status,
  }
}
