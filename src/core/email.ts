import { AuthError } from './errors'

const MAX_LENGTH = 254
const MAX_LOCAL = 64
const MAX_LABEL = 63

// After NFKC folding, fullwidth letters become ASCII, but look-alike letters from other
// scripts (Cyrillic "а") stay non-ASCII. Both the local part and the domain below are pure
// ASCII, so those are rejected: that closes the homoglyph class of account-confusion bugs.
//
// The local part is an RFC 5322 dot-atom: runs of "atext" characters separated by single
// dots. Quoting, comments and the separators , ; < > ( ) [ ] : " \ are not accepted, so no mail
// library can read a stored address as two recipients or as a display-name form.
const LOCAL_PART = /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/
// A hostname label: letters, digits and inner hyphens.
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/

/**
 * Canonical form used for storage and comparison: NFKC, trimmed, lower-cased.
 * Throws VALIDATION_ERROR for anything that is not a plain ASCII address with a hostname domain.
 */
export function normalizeEmail(input: string): string {
  const email = input.normalize('NFKC').trim().toLowerCase()
  const invalid = () => new AuthError('VALIDATION_ERROR', 'Invalid email address.')

  if (email.length === 0 || email.length > MAX_LENGTH) throw invalid()

  const parts = email.split('@')
  if (parts.length !== 2) throw invalid()
  const [local, domain] = parts as [string, string]
  if (local.length > MAX_LOCAL || !LOCAL_PART.test(local)) throw invalid()

  const labels = domain.split('.')
  if (labels.length < 2) throw invalid()
  for (const label of labels) {
    if (label.length > MAX_LABEL || !DOMAIN_LABEL.test(label)) throw invalid()
  }
  return email
}
