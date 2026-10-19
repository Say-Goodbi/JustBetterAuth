import { randomToken } from '../crypto/random'
import { prepareForVerify, type PasswordPolicy } from './policy'

export interface PasswordHasher {
  hash(password: string): Promise<string>
  /** Never throws: a malformed hash simply does not verify. */
  verify(hash: string, password: string): Promise<boolean>
  /** True when the stored hash uses weaker parameters than the current ones. */
  needsRehash(hash: string): boolean
}

export interface Argon2Options {
  /** KiB. Default 19456 (19 MiB), the OWASP minimum for argon2id with t=2, p=1. */
  memoryCost?: number
  timeCost?: number
  parallelism?: number
}

const ARGON2ID = 2 // `Algorithm.Argon2id`; the package's const enum cannot be imported under isolatedModules

/**
 * argon2id through `@node-rs/argon2` (an optional peer dependency, loaded on first use so
 * edge runtimes that supply their own `PasswordHasher` never import it). Parameters live
 * inside each PHC hash, so they can be raised later and `needsRehash` upgrades old hashes.
 */
export async function createArgon2Hasher(options: Argon2Options = {}): Promise<PasswordHasher> {
  const argon2 = await import('@node-rs/argon2')
  const params = { memoryCost: 19456, timeCost: 2, parallelism: 1, ...options }

  return {
    hash: (password) => argon2.hash(password, params),

    async verify(hash, password) {
      try {
        return await argon2.verify(hash, password)
      } catch {
        return false
      }
    },

    needsRehash(hash) {
      try {
        const parsed = argon2.parseOptions(hash)
        return (
          (parsed.algorithm as number) !== ARGON2ID ||
          parsed.memoryCost < params.memoryCost ||
          parsed.timeCost < params.timeCost ||
          parsed.parallelism < params.parallelism
        )
      } catch {
        return true
      }
    },
  }
}

export interface PasswordVerifier {
  /**
   * Checks a password against a stored hash, or against nothing when the user does not
   * exist or has no password (`hash` is null). In that case it still performs a full hash
   * verification against a throw-away hash, so the response time does not reveal whether
   * the account exists. Always returns false for a null hash.
   *
   * The sign-in rules are applied here, so no caller can skip them: the password is NFKC
   * normalized, and one longer than the policy maximum is refused with INVALID_CREDENTIALS
   * before any hashing happens (for known and unknown users alike).
   */
  verify(hash: string | null, password: string): Promise<boolean>
}

export function createPasswordVerifier(
  hasher: PasswordHasher,
  policy: PasswordPolicy,
): PasswordVerifier {
  let dummy: Promise<string> | undefined
  return {
    async verify(hash, rawPassword) {
      const password = prepareForVerify(rawPassword, policy)
      if (hash !== null) return hasher.verify(hash, password)
      dummy ??= hasher.hash(randomToken(16))
      try {
        await hasher.verify(await dummy, password)
      } catch (error) {
        dummy = undefined // do not remember a failure
        throw error
      }
      return false
    },
  }
}
