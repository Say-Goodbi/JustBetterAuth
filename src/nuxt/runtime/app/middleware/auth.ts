import { defineNuxtRouteMiddleware, navigateTo, useRuntimeConfig } from '#imports'
import { useAuth } from '../composables/useAuth'

/** Sends anonymous visitors to the login route, remembering where they wanted to go. */
export default defineNuxtRouteMiddleware(async (to) => {
  const config = useRuntimeConfig().public.justbetterauth as { loginRoute: string }
  const auth = useAuth()
  if (!auth.loaded.value) await auth.refresh()
  if (auth.loggedIn.value) return
  return navigateTo({ path: config.loginRoute, query: { returnTo: to.fullPath } })
})
