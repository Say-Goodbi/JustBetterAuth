const PLACEHOLDER_ORIGIN = 'http://return-to.invalid'
// Backslashes and control characters (browsers strip tabs and newlines inside URLs, so
// `/\t/evil.com` can become `//evil.com`).
const FORBIDDEN = /[\\\u0000-\u001f\u007f]/

/**
 * Only same-site relative paths survive. Everything else becomes `/`, which stops
 * open redirects after sign-in (`//evil.com`, `https://evil.com`, `/\evil.com`...).
 */
export function sanitizeReturnTo(value: string | null | undefined): string {
  if (!value || value.length > 2048) return '/'
  if (!value.startsWith('/') || value.startsWith('//') || FORBIDDEN.test(value)) return '/'
  try {
    if (new URL(value, PLACEHOLDER_ORIGIN).origin !== PLACEHOLDER_ORIGIN) return '/'
  } catch {
    return '/'
  }
  return value
}
