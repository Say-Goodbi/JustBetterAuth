// Every log line goes through the redactor. Tokens, codes, cookies and passwords
// must never reach a log sink, even by accident inside a nested object, an error message
// or a logged URL.

export type LogLevel = 'debug' | 'info' | 'warn' | 'error'
export type LogSink = (level: LogLevel, event: string, fields: Record<string, unknown>) => void

export interface Logger {
  log(level: LogLevel, event: string, fields?: Record<string, unknown>): void
}

const REDACTED = '[redacted]'
// These match anywhere in a key name.
const SECRET_KEY =
  /token|secret|password|authorization|cookie|verifier|nonce|api[-_]?key|credential|plaintext|jwt/i
// These are secrets in OAuth callbacks and vault columns but also common innocent words
// (`code: 'NEEDS_REAUTH'`), so they only match as whole keys.
const EXACT_SECRET_KEYS = new Set(['code', 'state', 'access', 'refresh', 'totp', 'backup'])

// Secrets that travel inside plain strings: JWTs, `Bearer xyz`, and query-style `code=abc`.
// `\b` keeps "postcode=75001" and "encode=1" untouched.
const JWT_LIKE = /\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*/g
const BEARER = /\bBearer\s+[\w.~+/=-]+/gi
const QUERY_SECRET =
  /\b(code|state|access_token|refresh_token|id_token|client_secret|password|api_?key|token)=[^&\s"'#]+/gi
const MAX_DEPTH = 6

function scrubString(text: string): string {
  return text
    .replace(JWT_LIKE, REDACTED)
    .replace(BEARER, `Bearer ${REDACTED}`)
    .replace(QUERY_SECRET, `$1=${REDACTED}`)
}

export function redact(value: unknown, depth = 0, seen = new WeakSet<object>()): unknown {
  if (typeof value === 'string') return scrubString(value)
  if (typeof value === 'bigint') return value.toString() // JSON.stringify cannot serialize BigInt
  if (value === null || typeof value !== 'object') return value
  if (value instanceof Uint8Array) return `[bytes:${value.length}]`
  if (value instanceof Date) return value.toISOString()
  if (depth >= MAX_DEPTH) return '[truncated]'
  if (seen.has(value)) return '[circular]'

  // `seen` holds only the ancestors of the current node, so an object that is merely
  // referenced twice is logged in full both times and only a real cycle is cut.
  seen.add(value)
  try {
    if (value instanceof Error) {
      return { name: value.name, message: redact(value.message, depth + 1, seen) }
    }
    if (Array.isArray(value)) return value.map((item) => redact(item, depth + 1, seen))

    const out: Record<string, unknown> = {}
    for (const [key, item] of Object.entries(value)) {
      const secret = SECRET_KEY.test(key) || EXACT_SECRET_KEYS.has(key.toLowerCase())
      out[key] = secret ? REDACTED : redact(item, depth + 1, seen)
    }
    return out
  } finally {
    seen.delete(value)
  }
}

export const consoleSink: LogSink = (level, event, fields) => {
  // Fields first, so a field named `level` or `event` cannot overwrite the real ones.
  console[level === 'debug' ? 'log' : level](JSON.stringify({ ...fields, level, event }))
}

export function createLogger(sink: LogSink | undefined): Logger {
  return {
    log(level, event, fields = {}) {
      try {
        sink?.(level, event, redact(fields) as Record<string, unknown>)
      } catch {
        // A broken log sink must never break authentication.
      }
    },
  }
}
