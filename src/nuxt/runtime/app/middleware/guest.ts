import { defineNuxtRouteMiddleware, navigateTo, useRuntimeConfig } from '#imports'
import { useAuth } from '../composables/useAuth'

/** Keeps signed-in users off the login and sign-up pages. */
export default defineNuxtRouteMiddleware(async () => {
  const config = useRuntimeConfig().public.justbetterauth as { homeRoute: string }
  const auth = useAuth()
  // A failed lookup counts as anonymous here: the login page must stay reachable.
  if (!auth.loaded.value) await auth.refresh().catch(() => null)
  if (auth.loggedIn.value) return navigateTo(config.homeRoute)
})
