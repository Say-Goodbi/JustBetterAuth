import type { H3Error } from 'h3'
import { exposeAuthError } from '../auth-error'

/** The part of Nitro's app this plugin uses (no import: nitropack is not a dependency). */
interface NitroAppHooks {
  hooks: { hook(name: 'error', handler: (error: H3Error) => void): unknown }
}

// A Nitro plugin is a function of the Nitro app (`defineNitroPlugin` only returns it). Nitro runs
// its `error` hooks before its error handler builds the response; this hook must stay synchronous
// so the change is in place by then.
export default function authErrorsPlugin(nitroApp: NitroAppHooks): void {
  nitroApp.hooks.hook('error', exposeAuthError)
}
