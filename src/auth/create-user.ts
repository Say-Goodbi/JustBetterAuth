import { normalizeEmail } from '../core/email'
import { AuthError } from '../core/errors'
import { uuidv7 } from '../crypto/random'
import { preparePassword } from '../password/policy'
import { StorageError, type User } from '../storage/types'
import type { Auth, Deps, PublicUser } from './types'
import { toPublicUser } from './views'

type CreateUserInput = Parameters<Auth['api']['createUser']>[0]

/**
 * A user made by the app itself (a seed, a script), with the same password policy, breach check and
 * hash as a sign-up. Sends no mail. Awaits the `user.created` hook. Null when the address is taken,
 * so it can run on every boot.
 */
export async function createUser(deps: Deps, input: CreateUserInput): Promise<PublicUser | null> {
  const email = normalizeEmail(input.email)
  const password = preparePassword(input.password, deps.policy)
  if ((await deps.checkBreached(password)) === 'breached') throw new AuthError('BREACHED_PASSWORD')
  if (await deps.storage.users.byEmail(email)) return null

  const now = deps.clock()
  const user: User = {
    id: uuidv7(now.getTime()),
    email,
    emailVerifiedAt: input.emailVerified ? now : null,
    name: input.name?.trim() || null,
    image: null,
    passwordHash: await deps.hasher.hash(password),
    twoFactorEnabled: false,
    createdAt: now,
    updatedAt: now,
  }
  try {
    await deps.storage.users.create(user)
  } catch (error) {
    if (error instanceof StorageError && error.code === 'conflict') return null
    throw error
  }
  await deps.runHook('user.created', { user: toPublicUser(user) })
  return toPublicUser(user)
}
