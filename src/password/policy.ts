import { AuthError } from '../core/errors'

export interface PasswordPolicy {
  minLength: number
  maxLength: number
}

/** Length in Unicode code points, so an emoji or accented letter counts as one character. */
function lengthOf(text: string): number {
  return [...text].length
}

/**
 * Normalizes to NFKC so the same password typed on different keyboards or OSes compares
 * equal ("é" as one code point or as e + combining accent). Applied before every hash and verify.
 */
export function normalizePassword(password: string): string {
  return password.normalize('NFKC')
}

/** For a new password: enforces length and rejects blank passwords. No composition rules. */
export function preparePassword(password: string, policy: PasswordPolicy): string {
  const normalized = normalizePassword(password)
  const length = lengthOf(normalized)
  if (normalized.trim().length === 0)
    throw new AuthError('WEAK_PASSWORD', undefined, { reason: 'blank' })
  if (length < policy.minLength)
    throw new AuthError('WEAK_PASSWORD', undefined, {
      reason: 'too_short',
      minLength: policy.minLength,
    })
  if (length > policy.maxLength)
    throw new AuthError('WEAK_PASSWORD', undefined, {
      reason: 'too_long',
      maxLength: policy.maxLength,
    })
  return normalized
}

/**
 * For sign-in: only normalizes and caps the length, so a megabyte-long "password" cannot
 * be used to burn CPU in the hasher. It deliberately does not reveal the minimum length.
 */
export function prepareForVerify(password: string, policy: PasswordPolicy): string {
  const normalized = normalizePassword(password)
  if (lengthOf(normalized) > policy.maxLength) throw new AuthError('INVALID_CREDENTIALS')
  return normalized
}
