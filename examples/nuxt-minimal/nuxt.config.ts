export default defineNuxtConfig({
  compatibilityDate: '2026-12-01',
  modules: ['justbetterauth/nuxt'],
  justbetterauth: { basePath: '/api/auth', loginRoute: '/login', homeRoute: '/' },
})
