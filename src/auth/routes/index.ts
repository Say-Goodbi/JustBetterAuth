import type { ResolvedConfig } from '../../core/config'
import type { AuthRoute } from '../handler'
import { changePassword, forgotPassword, resetPassword } from './password'
import { sendVerification, verifyEmail } from './email'
import { deleteAccount, getAccounts, patchAccount } from './accounts'
import { confirmTwoFactor, enableTwoFactor } from './two-factor-enroll'
import { disableTwoFactor, regenerateBackupCodes } from './two-factor-manage'
import { verifyTwoFactor } from './two-factor-verify'
import { oauthCallback, oauthStart } from './oauth'
import { nativeLinkStart, oauthExchange } from './native'
import { getSession, signOut } from './session'
import { listSessions, revokeOtherSessions, revokeSession } from './sessions'
import { signIn } from './sign-in'
import { signUp } from './sign-up'

/** Routes for the enabled features. A disabled feature answers 404, as if it did not exist. */
export function builtInRoutes(config: ResolvedConfig): AuthRoute[] {
  const routes: AuthRoute[] = [
    signOut,
    getSession,
    listSessions,
    revokeSession,
    revokeOtherSessions,
  ]
  routes.push(oauthStart, oauthCallback, getAccounts, patchAccount, deleteAccount)
  if (config.native.enabled) routes.push(oauthExchange)
  if (config.native.enabled && config.accountLinking.enabled) routes.push(nativeLinkStart)
  // Turning two-step off stops new enrolments only: enrolled users still verify and can turn it off.
  if (config.twoFactor.enabled) routes.push(enableTwoFactor, confirmTwoFactor)
  routes.push(verifyTwoFactor, disableTwoFactor, regenerateBackupCodes)
  if (config.emailPassword.enabled && config.signUp.enabled) routes.push(signUp)
  if (config.emailPassword.enabled)
    routes.push(
      signIn,
      sendVerification,
      verifyEmail,
      forgotPassword,
      resetPassword,
      changePassword,
    )
  return routes
}
