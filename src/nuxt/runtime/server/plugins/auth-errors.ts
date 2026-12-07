import { defineNitroPlugin } from 'nitropack/runtime'
import { exposeAuthError } from '../auth-error'

// Nitro runs its `error` hooks before its error handler builds the response; this hook must stay
// synchronous so the change is in place by then.
export default defineNitroPlugin((nitroApp) => {
  nitroApp.hooks.hook('error', (error) => {
    exposeAuthError(error as Parameters<typeof exposeAuthError>[0])
  })
})
