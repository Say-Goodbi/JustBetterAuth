import { describe, expect, it } from 'vitest'
import { ConfigError } from '../../src/core/errors'
import { RATE_RULE_NAMES, type RateRule } from '../../src/core/rate-limit'
import * as email from '../../src/auth/routes/email'
import * as native from '../../src/auth/routes/native'
import * as oauth from '../../src/auth/routes/oauth'
import * as password from '../../src/auth/routes/password'
import * as signIn from '../../src/auth/routes/sign-in'
import * as signUp from '../../src/auth/routes/sign-up'
import * as enroll from '../../src/auth/routes/two-factor-enroll'
import * as manage from '../../src/auth/routes/two-factor-manage'
import * as verify from '../../src/auth/routes/two-factor-verify'
import { GOOD_PASSWORD, setup } from './helpers'

const isRule = (value: unknown): value is RateRule =>
  typeof value === 'object' && value !== null && 'name' in value && 'windowSeconds' in value

describe('rateLimits option', () => {
  it('names exactly the rules the routes use', () => {
    const modules = [email, native, oauth, password, signIn, signUp, enroll, manage, verify]
    const used = modules.flatMap((module) => Object.values(module).filter(isRule))
    expect(used.map((rule) => rule.name).sort()).toEqual([...RATE_RULE_NAMES].sort())
  })

  const signUpOnce = (call: ReturnType<typeof setup>['call'], i: number) =>
    call('POST', '/sign-up/email', { body: { email: `u${i}@example.com`, password: GOOD_PASSWORD } })

  it('applies a new limit to a rule', async () => {
    const { call } = setup({ rateLimits: { 'sign-up:ip': { limit: 2 } } })
    expect((await signUpOnce(call, 1)).status).toBe(200)
    expect((await signUpOnce(call, 2)).status).toBe(200)
    expect((await signUpOnce(call, 3)).status).toBe(429)
  })

  it('applies a new window to a rule', async () => {
    const { call, clock } = setup({ rateLimits: { 'sign-up:ip': { limit: 1, windowSeconds: 10 } } })
    expect((await signUpOnce(call, 1)).status).toBe(200)
    expect((await signUpOnce(call, 2)).status).toBe(429)
    clock.advance(10_000)
    expect((await signUpOnce(call, 3)).status).toBe(200)
  })

  it('turns a rule off with false and leaves the others on', async () => {
    const { call } = setup({ rateLimits: { 'sign-up:ip': false } })
    for (let i = 0; i < signUp.SIGN_UP_IP_RULE.limit + 5; i++) {
      expect((await signUpOnce(call, i)).status).toBe(200)
    }
    // Other rules keep their limits.
    for (let i = 0; i < password.FORGOT_IP_RULE.limit; i++) {
      await call('POST', '/password/forgot', { body: { email: `f${i}@example.com` } })
    }
    expect(
      (await call('POST', '/password/forgot', { body: { email: 'last@example.com' } })).status,
    ).toBe(429)
  })

  it('refuses unknown rule names and out-of-range numbers at startup', () => {
    expect(() => setup({ rateLimits: { 'sign-in:typo': false } as never })).toThrow(ConfigError)
    expect(() => setup({ rateLimits: { 'sign-in:ip': { limit: 0 } } })).toThrow(ConfigError)
    expect(() => setup({ rateLimits: { 'sign-in:ip': { windowSeconds: 1.5 } } })).toThrow(
      ConfigError,
    )
    expect(() => setup({ rateLimits: { 'sign-in:ip': { limit: 5, extra: 1 } as never } })).toThrow(
      ConfigError,
    )
  })
})
