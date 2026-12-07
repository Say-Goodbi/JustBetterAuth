import { createError } from 'h3'
import { describe, expect, it } from 'vitest'
import { AuthError } from '../src/core/errors'
import { exposeAuthError } from '../src/nuxt/runtime/server/auth-error'

/** What h3 does with anything an app route throws that is not its own error. */
function asH3(thrown: unknown) {
  const error = createError(thrown as Error)
  error.unhandled = true
  return error
}

describe('an AuthError thrown in an app route (Nuxt)', () => {
  it('keeps its status and code, and is no longer reported as unhandled', () => {
    const error = asH3(new AuthError('SCOPE_MISSING'))
    exposeAuthError(error)
    expect(error.statusCode).toBe(new AuthError('SCOPE_MISSING').status)
    expect(error.data).toEqual({ code: 'SCOPE_MISSING' })
    expect(error.unhandled).toBe(false)
  })

  it('leaves server errors (5xx) and other errors alone', () => {
    const internal = asH3(new AuthError('INTERNAL'))
    exposeAuthError(internal)
    expect(internal.unhandled).toBe(true)
    expect(internal.data).toBeUndefined()

    const other = asH3(new Error('boom'))
    exposeAuthError(other)
    expect(other.unhandled).toBe(true)
  })
})
