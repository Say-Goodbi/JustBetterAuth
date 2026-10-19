import { jsonResponse } from '../../core/http'
import { AuthError } from '../../core/errors'
import { accountPatch, listAccounts, unlinkAccount, updateAccount } from '../accounts'
import type { AuthRoute } from '../handler'
import { parseBody } from '../parse'

export const getAccounts: AuthRoute = {
  method: 'GET',
  path: '/accounts',
  auth: 'session',
  summary: "List the user's linked provider accounts",
  async handler({ deps, state }) {
    return jsonResponse(200, { accounts: await listAccounts(deps, state!.user.id) })
  },
}

/** Renaming is open to any session; changing which account signs you in needs a recent login. */
export const patchAccount: AuthRoute = {
  method: 'PATCH',
  path: '/accounts/:id',
  auth: 'session',
  summary: 'Rename a linked account or make it the sign-in identity of its provider',
  body: accountPatch,
  async handler(context) {
    const { deps, state, params } = context
    const patch = parseBody(accountPatch, await context.readBody())
    if (patch.isLoginIdentity !== undefined && !deps.sessions.isFresh(state!.session)) {
      throw new AuthError('REAUTH_REQUIRED')
    }
    return jsonResponse(200, {
      account: await updateAccount(deps, state!.user.id, params.id!, patch),
    })
  },
}

export const deleteAccount: AuthRoute = {
  method: 'DELETE',
  path: '/accounts/:id',
  auth: 'fresh',
  summary: 'Unlink an account (revoked at the provider); refused for the last way to sign in',
  async handler({ deps, state, params }) {
    await unlinkAccount(deps, state!.user.id, params.id!)
    return jsonResponse(200, { status: 'unlinked' })
  },
}
