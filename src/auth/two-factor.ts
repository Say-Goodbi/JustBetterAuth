import { AuthError } from '../core/errors'
import { base32Decode } from '../twofactor/base32'
import { hashBackupCode } from '../twofactor/backup-codes'
import { verifyTotp } from '../twofactor/totp'
import type { TwoFactor, User } from '../storage/types'
import type { Deps } from './types'

/** The enrollment's secret as bytes. Stored sealed: the AAD is `${userId}:totp`. */
export async function openSecret(deps: Deps, row: TwoFactor): Promise<Uint8Array> {
  const text = await deps.config.sealer.open({
    rowId: row.userId,
    column: 'totp',
    ciphertext: row.secretEnc,
    keyVersion: row.encKeyVersion,
  })
  return base32Decode(text)
}

export interface SecondFactorInput {
  code?: string
  backupCode?: string
}

/**
 * Checks one second-factor answer for a user with a confirmed enrollment and uses it up: a TOTP
 * step is recorded (compare-and-set) so the same code never works twice, a backup code is consumed
 * in one conditional update. Returns which kind was accepted, or null. Anything wrong, missing or
 * unreadable is null: the caller answers with the same error for all of them.
 */
export async function checkSecondFactor(
  deps: Deps,
  userId: string,
  input: SecondFactorInput,
): Promise<'totp' | 'backup' | null> {
  const row = await deps.storage.twoFactor.get(userId)
  if (!row || row.confirmedAt === null) return null

  if (input.code !== undefined) {
    let secret: Uint8Array
    try {
      secret = await openSecret(deps, row)
    } catch (error) {
      if (error instanceof AuthError && error.code === 'DECRYPT_FAILED') return null
      throw error
    }
    const step = await verifyTotp(secret, input.code, deps.clock(), row.lastUsedStep)
    if (step === null) return null
    return (await deps.storage.twoFactor.markStep(userId, step)) ? 'totp' : null
  }

  if (input.backupCode !== undefined) {
    const hash = await hashBackupCode(userId, input.backupCode)
    if (hash === null) return null
    return (await deps.storage.backupCodes.consume(userId, hash, deps.clock())) ? 'backup' : null
  }
  return null
}

/**
 * Proof that the person at the keyboard owns the account, for changes that could lock the owner out
 * or hand a thief a second factor (disabling, new backup codes, enrolling). A recent sign-in is
 * not enough: the password, or for a user who has none a current code or backup code.
 */
export async function proveOwnership(
  deps: Deps,
  user: User,
  input: SecondFactorInput & { password?: string | undefined },
): Promise<void> {
  if (user.passwordHash) {
    if (
      input.password === undefined ||
      !(await deps.verifier.verify(user.passwordHash, input.password))
    ) {
      throw new AuthError('INVALID_CREDENTIALS')
    }
    return
  }
  if (!(await checkSecondFactor(deps, user.id, input))) throw new AuthError('MFA_INVALID_CODE')
}
