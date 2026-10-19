// One error type for everything the library reports to callers.
// Codes are the public contract: stable, machine-readable, never contain secrets.

const STATUS = {
  INVALID_CREDENTIALS: 401,
  EMAIL_NOT_VERIFIED: 403,
  RATE_LIMITED: 429,
  CSRF_ORIGIN_MISMATCH: 403,
  UNAUTHENTICATED: 401,
  REAUTH_REQUIRED: 401,
  MFA_REQUIRED: 401,
  MFA_INVALID_CODE: 401,
  OAUTH_STATE_INVALID: 400,
  OAUTH_PROVIDER_ERROR: 400,
  OAUTH_ISS_MISMATCH: 400,
  ID_TOKEN_INVALID: 400,
  ACCOUNT_NOT_FOUND: 404,
  ACCOUNT_AMBIGUOUS: 409,
  ACCOUNT_NOT_LOGIN_IDENTITY: 403,
  ACCOUNT_OWNED_BY_OTHER_USER: 409,
  LAST_LOGIN_METHOD: 409,
  EMAIL_EXISTS_UNTRUSTED: 409,
  SIGN_IN_REFUSED: 403,
  NEEDS_REAUTH: 409,
  SCOPE_MISSING: 403,
  PROVIDER_UNAVAILABLE: 502,
  REFRESH_TIMEOUT: 504,
  WEAK_PASSWORD: 400,
  BREACHED_PASSWORD: 400,
  VALIDATION_ERROR: 400,
  TOKEN_INVALID: 400,
  NOT_FOUND: 404,
  METHOD_NOT_ALLOWED: 405,
  PAYLOAD_TOO_LARGE: 413,
  DECRYPT_FAILED: 500,
  INTERNAL: 500,
} as const

export type AuthErrorCode = keyof typeof STATUS

const DEFAULT_MESSAGE: Record<AuthErrorCode, string> = {
  INVALID_CREDENTIALS: 'Invalid email or password.',
  EMAIL_NOT_VERIFIED: 'Verify your email address first.',
  RATE_LIMITED: 'Too many attempts. Try again later.',
  CSRF_ORIGIN_MISMATCH: 'Request origin is not allowed.',
  UNAUTHENTICATED: 'Sign in required.',
  REAUTH_REQUIRED: 'Sign in again to continue.',
  MFA_REQUIRED: 'A second factor is required.',
  MFA_INVALID_CODE: 'Invalid code.',
  OAUTH_STATE_INVALID: 'The sign-in attempt expired or is invalid. Start again.',
  OAUTH_PROVIDER_ERROR: 'The provider reported an error.',
  OAUTH_ISS_MISMATCH: 'The provider response did not come from the expected issuer.',
  ID_TOKEN_INVALID: 'The provider identity token is invalid.',
  ACCOUNT_NOT_FOUND: 'Account not found.',
  ACCOUNT_AMBIGUOUS: 'More than one account matches. Choose one.',
  ACCOUNT_NOT_LOGIN_IDENTITY: 'This account is not your sign-in account.',
  ACCOUNT_OWNED_BY_OTHER_USER: 'This account is already linked to another user.',
  LAST_LOGIN_METHOD: 'You cannot remove your last way to sign in.',
  EMAIL_EXISTS_UNTRUSTED: 'An account with this email exists. Sign in first, then link.',
  SIGN_IN_REFUSED: 'Signing in with this account is not allowed.',
  NEEDS_REAUTH: 'The connection expired. Reconnect the account.',
  SCOPE_MISSING: 'The connection lacks a required permission.',
  PROVIDER_UNAVAILABLE: 'The provider is temporarily unavailable.',
  REFRESH_TIMEOUT: 'Timed out waiting for a token refresh.',
  WEAK_PASSWORD: 'Choose a different password.',
  BREACHED_PASSWORD: 'This password appears in a known data breach.',
  VALIDATION_ERROR: 'Invalid request.',
  TOKEN_INVALID: 'This link is invalid or has expired.',
  NOT_FOUND: 'Not found.',
  METHOD_NOT_ALLOWED: 'Method not allowed.',
  PAYLOAD_TOO_LARGE: 'The request body is too large.',
  DECRYPT_FAILED: 'Stored secret could not be decrypted.',
  INTERNAL: 'Something went wrong.',
}

export class AuthError extends Error {
  readonly code: AuthErrorCode
  readonly status: number
  readonly details?: Record<string, unknown>

  constructor(code: AuthErrorCode, message?: string, details?: Record<string, unknown>) {
    super(message ?? DEFAULT_MESSAGE[code])
    this.name = 'AuthError'
    this.code = code
    this.status = STATUS[code]
    if (details) this.details = details
  }
}

export function isAuthError(value: unknown): value is AuthError {
  return value instanceof AuthError
}

/** Thrown by `createAuth` and the config helpers: a programmer or deployment mistake, not a request error. */
export class ConfigError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ConfigError'
  }
}

/** Anything that is not an AuthError becomes a generic INTERNAL error: no internals leak. */
export function toAuthError(error: unknown): AuthError {
  return isAuthError(error) ? error : new AuthError('INTERNAL')
}

/** `{ error: { code, message, details? } }`, the envelope used across the project. */
export function errorResponse(error: AuthError): Response {
  const headers = new Headers({ 'content-type': 'application/json', 'cache-control': 'no-store' })
  const retryAfter = error.details?.retryAfterSeconds
  if (error.status === 429 && typeof retryAfter === 'number') {
    headers.set('retry-after', String(Math.max(1, Math.ceil(retryAfter))))
  }
  const body = { error: { code: error.code, message: error.message, details: error.details } }
  return new Response(JSON.stringify(body), { status: error.status, headers })
}
