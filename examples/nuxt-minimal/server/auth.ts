import { createAuth } from 'justbetterauth'
import { createMemoryKv, createMemoryStorage } from 'justbetterauth/memory'
import { github } from 'justbetterauth/providers'

// In memory, so the example runs with nothing else installed: everything is lost on restart.
// For PostgreSQL and Redis, see the README's quick start.
export default createAuth({
  // The address browsers and phones reach this server at: a LAN address for a real phone.
  baseUrl: process.env.BASE_URL ?? 'http://127.0.0.1:3000',
  storage: createMemoryStorage(),
  kv: createMemoryKv(),
  // The mobile example (../expo-minimal) signs in with bearer tokens and returns to this redirect.
  native: { enabled: true, redirects: ['jbaexample://auth'] },
  vault: { keys: { 1: process.env.VAULT_KEY_1! }, activeKeyVersion: 1 },
  providers: process.env.GITHUB_CLIENT_ID
    ? [
        github({
          clientId: process.env.GITHUB_CLIENT_ID,
          clientSecret: process.env.GITHUB_CLIENT_SECRET!,
        }),
      ]
    : [],
  // No mail server here: the links are printed. Open them in the browser.
  sendEmail: async (message) => {
    console.log(`[mail] ${message.type} for ${message.to}: ${message.url ?? ''}`)
  },
})
