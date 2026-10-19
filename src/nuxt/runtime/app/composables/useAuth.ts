import {
  computed,
  useNuxtApp,
  useRequestFetch,
  useRoute,
  useRuntimeConfig,
  useState,
} from '#imports'
import { dedupeFor } from '../dedupe'
import { sanitizeReturnTo } from '../../../../oauth/return-to'
import type { PublicAccount, PublicSession, PublicUser } from '../../../../auth/types'

export interface AuthState {
  user: PublicUser
  session: PublicSession
}

/** Error thrown by the client calls: the library's envelope `{ error: { code, message, details? } }`. */
export class AuthClientError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number,
    readonly details?: unknown,
  ) {
    super(message)
    this.name = 'AuthClientError'
  }
}

export type SignInResult = { status: 'signed-in' } | { status: 'two-factor'; challenge: string }

/**
 * Client side of the auth API. State lives in `useState`, so SSR pages and `ssr: false` pages share
 * one source. The browser cookie does the authentication: nothing secret is kept here.
 */
/** Keeps a returnTo value from the URL to a same-site path (never `//evil.com` or `https://...`). */
export function useReturnTo(): string {
  const value = useRoute().query.returnTo
  return sanitizeReturnTo(typeof value === 'string' ? value : null)
}

export function useAuth() {
  const nuxtApp = useNuxtApp()
  const config = useRuntimeConfig().public.justbetterauth as { basePath: string }
  const base = config.basePath
  const state = useState<AuthState | null>('jba:session', () => null)
  const pending = useState<boolean>('jba:pending', () => false)
  const loaded = useState<boolean>('jba:loaded', () => false)

  // `useRequestFetch` calls the server in-process during SSR and forwards the visitor's cookies.
  const requestFetch = useRequestFetch()

  async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
    try {
      const data = await requestFetch<T>(`${base}${path}`, {
        method: method as 'GET',
        credentials: 'same-origin',
        ...(body === undefined ? {} : { body: body as Record<string, unknown> }),
      })
      return (data ?? null) as T
    } catch (caught) {
      // ofetch's FetchError carries the response status and the parsed body.
      const failure = caught as { status?: number; statusMessage?: string; data?: unknown }
      if (typeof failure.status !== 'number') throw caught
      const error = (
        failure.data as { error?: { code?: string; message?: string; details?: unknown } } | null
      )?.error
      throw new AuthClientError(
        error?.code ?? 'INTERNAL',
        error?.message ?? failure.statusMessage ?? 'Request failed',
        failure.status,
        error?.details,
      )
    }
  }

  /** Reads the session from the server; call it once on app start and after anything that changes it. */
  function refresh(): Promise<AuthState | null> {
    // Concurrent callers of this app (a layout and a page middleware) share one request. The owner
    // is the Nuxt app: on the server that is the current request, never another visitor's.
    return dedupeFor(nuxtApp, async () => {
      pending.value = true
      try {
        state.value = await call<AuthState | null>('GET', '/session')
        loaded.value = true
        return state.value
      } finally {
        pending.value = false
      }
    })
  }

  async function signInEmail(input: { email: string; password: string }): Promise<SignInResult> {
    const answer = await call<{ twoFactorRequired?: boolean; challenge?: string } | null>(
      'POST',
      '/sign-in/email',
      input,
    )
    if (answer?.twoFactorRequired && answer.challenge)
      return { status: 'two-factor', challenge: answer.challenge }
    await refresh()
    return { status: 'signed-in' }
  }

  /** Full-page navigation: the provider answers with a redirect, and the flow cookie is set on the way. */
  function oauth(
    provider: string,
    options: {
      intent?: 'login' | 'link'
      scopes?: string[]
      returnTo?: string
      loginHint?: string
      /** Ask the provider for its account picker, so a person signed in there can choose another. */
      selectAccount?: boolean
    } = {},
  ): void {
    const query = new URLSearchParams()
    if (options.intent) query.set('intent', options.intent)
    if (options.scopes?.length) query.set('scopes', options.scopes.join(' '))
    if (options.returnTo) query.set('returnTo', options.returnTo)
    if (options.loginHint) query.set('loginHint', options.loginHint)
    if (options.selectAccount) query.set('selectAccount', 'true')
    const queryString = query.toString()
    const suffix = queryString ? `?${queryString}` : ''
    window.location.assign(`${base}/oauth/${encodeURIComponent(provider)}/start${suffix}`)
  }

  return {
    session: computed(() => state.value?.session ?? null),
    user: computed(() => state.value?.user ?? null),
    loggedIn: computed(() => state.value !== null),
    loaded,
    pending,
    refresh,
    signIn: { email: signInEmail, oauth },
    async signUp(input: { email: string; password: string; name?: string }) {
      await call('POST', '/sign-up/email', input)
    },
    async signOut() {
      try {
        await call('POST', '/sign-out', {})
      } finally {
        // Even when the call fails (expired session, network), this browser must stop showing a user.
        state.value = null
        // A held second-step challenge belongs to the user who is leaving.
        useState<string | null>('jba:challenge').value = null
      }
    },
    email: {
      verify: (input: { token: string }) =>
        call<{ status: string }>('POST', '/email/verify', input),
      resendVerification: (input: { email: string }) =>
        call<{ status: string }>('POST', '/email/send-verification', input),
    },
    password: {
      forgot: (input: { email: string }) =>
        call<{ status: string }>('POST', '/password/forgot', input),
      change: (input: {
        currentPassword: string
        newPassword: string
        revokeOtherSessions?: boolean
      }) => call<{ status: string }>('POST', '/password/change', input),
      reset: (input: { token: string; newPassword: string }) =>
        call<{ status: string }>('POST', '/password/reset', input),
    },
    accounts: {
      list: () =>
        call<{ accounts: PublicAccount[] }>('GET', '/accounts').then((answer) => answer.accounts),
      link: (
        provider: string,
        options: { scopes?: string[]; returnTo?: string; selectAccount?: boolean } = {},
      ) => oauth(provider, { ...options, intent: 'link' }),
      unlink: (id: string) => call<void>('DELETE', `/accounts/${encodeURIComponent(id)}`),
      update: (id: string, patch: { label?: string; isLoginIdentity?: boolean }) =>
        call<{ account: PublicAccount }>('PATCH', `/accounts/${encodeURIComponent(id)}`, patch),
    },
    sessions: {
      list: () =>
        call<{ sessions: Array<PublicSession & { current: boolean }> }>('GET', '/sessions').then(
          (answer) => answer.sessions,
        ),
      revoke: (id: string) =>
        call<{ status: string }>('DELETE', `/sessions/${encodeURIComponent(id)}`),
      revokeOthers: () => call<{ count: number }>('POST', '/sessions/revoke-others', {}),
    },
    twoFactor: {
      verify: async (input: { challenge: string; code?: string; backupCode?: string }) => {
        await call('POST', '/two-factor/verify', input)
        await refresh()
      },
      enable: (input: { password?: string } = {}) =>
        call<{ secret: string; otpauthUri: string }>('POST', '/two-factor/enable', input),
      confirm: (input: { code: string }) =>
        call<{ backupCodes: string[] }>('POST', '/two-factor/confirm', input),
      disable: (input: { password?: string; code?: string; backupCode?: string }) =>
        call<void>('POST', '/two-factor/disable', input),
      regenerateBackupCodes: (
        input: { password?: string; code?: string; backupCode?: string } = {},
      ) => call<{ backupCodes: string[] }>('POST', '/two-factor/backup-codes', input),
    },
  }
}
