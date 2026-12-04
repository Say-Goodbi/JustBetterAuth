import { z } from 'zod'
import { normalizeEmail } from '../../core/email'
import { AuthError } from '../../core/errors'
import { jsonResponse } from '../../core/http'
import { ipKey } from '../../core/rate-limit'
import { uuidv7 } from '../../crypto/random'
import { preparePassword } from '../../password/policy'
import { StorageError } from '../../storage/types'
import { parseBody } from '../parse'
import type { AuthRoute } from '../handler'
import { issueToken } from '../tokens'
import type { Deps } from '../types'
import { toPublicUser } from '../views'

const body = z.object({
  email: z.string().max(320),
  password: z.string().max(1024),
  name: z
    .string()
    .trim()
    .min(1)
    .max(100)
    // eslint-disable-next-line no-control-regex
    .refine((value) => !/[\u0000-\u001f\u007f]/.test(value), 'no control characters')
    .optional(),
})

/** Caps the mail an address can receive from sign-ups; extra attempts still get the same answer. */
export const SIGN_UP_ADDRESS_RULE = { name: 'sign-up:address', limit: 3, windowSeconds: 3600 }
// Enough for a class or an office behind one address to sign up on the same morning.
export const SIGN_UP_IP_RULE = { name: 'sign-up:ip', limit: 20, windowSeconds: 3600 }

export function verificationUrl(deps: Deps, token: string): string {
  const url = new URL(deps.config.pages.verifyEmail, deps.config.baseUrl)
  url.searchParams.set('token', token)
  return url.toString()
}

/**
 * Always answers the same `verification_sent` and always does one password hash, whether or not
 * the address is registered, so neither the body nor the timing reveals which addresses exist.
 * The owner of an existing address is told by email instead.
 */
export const signUp: AuthRoute = {
  method: 'POST',
  path: '/sign-up/email',
  auth: 'none',
  summary: 'Create an account and mail the verification link',
  body: body,
  async handler(context) {
    const { deps } = context
    await deps.limiter.enforce(SIGN_UP_IP_RULE, ipKey(context.ip))

    const input = parseBody(body, await context.readBody())
    const email = normalizeEmail(input.email)
    const password = preparePassword(input.password, deps.policy)
    if ((await deps.checkBreached(password)) === 'breached') {
      throw new AuthError('BREACHED_PASSWORD')
    }

    const mailAllowed = (await deps.limiter.hit(SIGN_UP_ADDRESS_RULE, email)).allowed
    const passwordHash = await deps.hasher.hash(password)
    const created = await createUser(deps, { email, passwordHash, name: input.name ?? null })

    const existing = created ? null : await deps.storage.users.byEmail(email)
    if (existing && mailAllowed) {
      deps.sendEmail({
        type: 'signup_existing_account',
        to: existing.email,
        user: { id: existing.id, ...(existing.name ? { name: existing.name } : {}) },
      })
    }
    return jsonResponse(200, { status: 'verification_sent' })
  },
}

/** Creates the user and its first verification email. Returns false when the address is taken. */
async function createUser(
  deps: Deps,
  input: { email: string; passwordHash: string; name: string | null },
): Promise<boolean> {
  if (await deps.storage.users.byEmail(input.email)) return false
  const now = deps.clock()
  const user = {
    id: uuidv7(now.getTime()),
    email: input.email,
    emailVerifiedAt: null,
    name: input.name,
    image: null,
    passwordHash: input.passwordHash,
    twoFactorEnabled: false,
    createdAt: now,
    updatedAt: now,
  }
  let issued: { token: string; expiresAt: Date }
  try {
    issued = await deps.storage.transaction(async (tx) => {
      await tx.users.create(user)
      return issueToken(tx, deps.clock, {
        userId: user.id,
        type: 'verify_email',
        ttlSeconds: deps.config.emailPassword.verificationTtlSeconds,
      })
    })
  } catch (error) {
    // Lost a race with another sign-up for the same address.
    if (error instanceof StorageError && error.code === 'conflict') return false
    throw error
  }

  deps.sendEmail({
    type: 'verify_email',
    to: user.email,
    user: { id: user.id, ...(user.name ? { name: user.name } : {}) },
    url: verificationUrl(deps, issued.token),
    expiresAt: issued.expiresAt,
  })
  // Not awaited: a slow hook would make a new address slower to answer than a registered one.
  void deps.runHook('user.created', { user: toPublicUser(user) })
  return true
}
