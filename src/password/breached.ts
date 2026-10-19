import { bytesToHex } from '../crypto/encoding'
import { sha1 } from '../crypto/hash'

export type BreachResult = 'breached' | 'ok' | 'unknown'

export interface BreachCheckOptions {
  fetch?: typeof fetch
  timeoutMs?: number
  /** Called with a short reason when the check could not complete. Never receives the password. */
  onUnavailable?: (reason: string) => void
}

/**
 * Have I Been Pwned range API with k-anonymity: only the first 5 hex characters of the
 * password's SHA-1 leave this process. Fails open (`unknown`) on any network problem, so an
 * outage there never blocks sign-up.
 */
export async function checkBreachedPassword(
  password: string,
  options: BreachCheckOptions = {},
): Promise<BreachResult> {
  const doFetch = options.fetch ?? fetch
  const hash = bytesToHex(await sha1(password)).toUpperCase()
  const prefix = hash.slice(0, 5)
  const suffix = hash.slice(5)

  try {
    const response = await doFetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { 'Add-Padding': 'true', 'User-Agent': 'justbetterauth' },
      signal: AbortSignal.timeout(options.timeoutMs ?? 2000),
    })
    if (!response.ok) {
      options.onUnavailable?.(`status ${response.status}`)
      return 'unknown'
    }
    for (const line of (await response.text()).split('\n')) {
      const [candidate, count] = line.trim().split(':')
      if (candidate === suffix) return Number(count) > 0 ? 'breached' : 'ok' // padding rows have count 0
    }
    return 'ok'
  } catch {
    options.onUnavailable?.('request failed')
    return 'unknown'
  }
}
