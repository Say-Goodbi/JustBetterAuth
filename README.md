# JustBetterAuth

Secure-by-default authentication for TypeScript apps whose users connect third-party accounts: sign-in, sessions, and a **token vault** that lets your server call Google, GitHub, Spotify and others on a user's behalf, safely and from background jobs.

> **Status: `0.x`.** On npm as `justbetterauth`, published from CI when a `vX.Y.Z` tag is pushed (see [CONTRIBUTING.md](CONTRIBUTING.md#releasing-maintainers)). The API may change between minor versions (see the [changelog](CHANGELOG.md)).

## Why

Most auth libraries stop at "the user is signed in". An app that shows a user's Gmail, calendar or playlists needs more: several linked accounts per provider, provider tokens stored encrypted, refreshed correctly when two requests need them at once, and reachable from server code that has no request in hand. JustBetterAuth is built around that, with a small core you can read in an afternoon.

- **OAuth 2.1 client, written by hand.** Authorization code with PKCE S256 on every flow, `state` bound to the browser, `nonce` and id_token checks, the RFC 9207 `iss` check, exact redirect URIs. It is a client only, never an authorization server.
- **Token vault.** `auth.vault.getAccessToken({ userId, provider })` from anywhere on the server; single-flight refresh, refresh-token rotation, explicit account choice when a user has several, and `needs_reauth` when a grant is gone.
- **Accounts.** Several accounts per provider per user, one of them the sign-in account. Auto-link by email only when the provider vouches for the address.
- **Email and password**, with verification, reset and the breached-password check; **TOTP two-factor** with backup codes.
- **Storage you own.** Drizzle on PostgreSQL with readable SQL migrations, Redis for short-lived keys, in-memory for tests.
- **Nuxt module** over a Web-standard `handler(Request): Response` core.

Providers: Google, Microsoft, GitHub, Spotify, LinkedIn (sign-in only) and any OpenID Connect provider from its discovery URL.

## Secure defaults

| What                    | Default                                                                                                                                       | Can it be turned off?                                                                            |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Provider tokens at rest | AES-256-GCM, versioned keys, bound to their row and column                                                                                    | No                                                                                               |
| PKCE                    | S256 on every flow                                                                                                                            | No                                                                                               |
| Session cookie          | `HttpOnly`, `SameSite=Lax`, `Secure` and `__Host-` on https                                                                                   | `session.sameSite: 'strict'`; `session.cookieDomain` shares it with subdomains (`__Secure-`)     |
| Session token           | 32 random bytes; only its SHA-256 is stored; new token on sign-in, second factor, account link, password and two-factor changes               | No                                                                                               |
| CSRF                    | Requests other than GET, HEAD and OPTIONS need a trusted `Origin` (or `Sec-Fetch-Site: same-origin`)                                          | No                                                                                               |
| Two-step sign-in        | Once a user turns it on, asked after every sign-in, by password or by provider                                                                | `twoFactor.applyToOAuthSignIn: false` leaves it to the provider on provider sign-ins             |
| Email verification      | Required before an email and password sign-in                                                                                                 | `emailPassword.requireEmailVerification: false`                                                  |
| Passwords               | argon2id (19 MiB, t=2, p=1), 10 to 128 characters, breached-password check (HIBP k-anonymity; fails open, and logs, when HIBP is unreachable) | Configurable: the length bounds (8 to 1024), the hasher and its parameters, the breach check     |
| Rate limits             | Per client address (IPv6 by /64) and per address or account, counted in the Kv store                                                          | `rateLimits`: change any rule's limit and window, or turn a rule off                            |
| Email auto-link         | Only when the provider vouches for the address (Microsoft only with `xms_edov`)                                                               | Fixed for the built-in providers; the generic `oidc()` provider takes your own `emailTrust` rule |
| Logging                 | Values under token, secret, password, cookie… keys and anything shaped like a JWT are redacted                                                | No                                                                                               |

The whole model, with its threat table and known limitations: [security model](https://github.com/Say-Goodbi/JustBetterAuth/blob/main/ARCHITECTURE.md). To report a vulnerability: [SECURITY.md](SECURITY.md).

## Quick start (Nuxt, Drizzle, PostgreSQL, Redis)

On Node `^22.18` or `>=24.12`, with PostgreSQL and Redis 6.2 or later, add it with the peers for the adapters you use:

```sh
pnpm add justbetterauth @node-rs/argon2 drizzle-orm postgres ioredis
```

```ts
// nuxt.config.ts
export default defineNuxtConfig({
  modules: ['justbetterauth/nuxt'],
  // basePath must be the same here and in createAuth (both default to /api/auth)
  justbetterauth: { basePath: '/api/auth', loginRoute: '/login', homeRoute: '/' },
})
```

The database client, in `server/utils/db.ts`:

```ts
import { drizzle } from 'drizzle-orm/postgres-js'
import postgres from 'postgres'

export const db = drizzle(postgres(process.env.DATABASE_URL!))
```

The instance, in `server/auth.ts` (the module uses this file's default export):

```ts
import Redis from 'ioredis'
import { createAuth } from 'justbetterauth'
import { drizzleStorage } from 'justbetterauth/drizzle'
import { github, google } from 'justbetterauth/providers'
import { redisKv } from 'justbetterauth/redis'
import { db } from './utils/db'

export default createAuth({
  baseUrl: 'http://127.0.0.1:3000',
  storage: drizzleStorage(db),
  kv: redisKv(new Redis(process.env.REDIS_URL!)),
  vault: {
    keys: { 1: process.env.VAULT_KEY_1! }, // 32 random bytes, base64: openssl rand -base64 32
    activeKeyVersion: 1,
  },
  providers: [
    google({
      clientId: process.env.GOOGLE_CLIENT_ID!,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
    }),
    github({
      clientId: process.env.GITHUB_CLIENT_ID!,
      clientSecret: process.env.GITHUB_CLIENT_SECRET!,
    }),
  ],
  sendEmail: async (message) => {
    // Deliver it (nodemailer...): message.type, message.to, and message.url for the verification
    // and reset links. Email sign-in waits for the verification link, so this must really send.
  },
})
```

The migrations, before the first request, in `server/plugins/migrate.ts`:

```ts
import { migrate } from 'justbetterauth/drizzle'
import { db } from '../utils/db'

// Creates and updates the jba_* tables; safe on every start (an advisory lock serializes instances).
export default defineNitroPlugin(async () => {
  await migrate(db)
})
```

Expired sessions and used or expired email links stay in the database until `cleanup()` deletes them. Schedule it, in `server/plugins/cleanup.ts`:

```ts
// Hourly; several instances running it at once is harmless. On serverless, call
// useServerAuth().api.cleanup() from your platform's cron instead.
export default defineNitroPlugin(() => {
  const hourly = setInterval(() => {
    useServerAuth().api.cleanup().catch((error) => console.error('auth cleanup failed', error))
  }, 60 * 60 * 1000)
  hourly.unref()
})
```

**The pages are yours.** The library redirects to, or emails links to, pages your app provides: the `loginRoute`, `/verify-email` and `/reset-password` (they read `?token=`, remove it from the address bar and POST it), `/two-factor` (the second-factor challenge) and `/auth-error` (`?code=`). Change the paths with `pages` in `createAuth`. Inside your pages:

```vue
<script setup lang="ts">
definePageMeta({ middleware: 'auth' }) // or 'guest' on the sign-in page
const { user, signIn, signOut, accounts } = useAuth()
// signIn.email({ email, password }), signIn.oauth('google'),
// accounts.link('github', { scopes: ['repo'] }): ask for the scopes the server code below needs
</script>
```

A server route calling a provider for the signed-in user:

```ts
// server/api/repos.get.ts
import { UpstreamUnauthorized } from 'justbetterauth'

export default defineEventHandler(async (event) => {
  const { user } = await requireUserSession(event)
  return useServerAuth().vault.withAccessToken(
    { userId: user.id, provider: 'github', requiredScopes: ['repo'] },
    async (token) => {
      const response = await fetch('https://api.github.com/user/repos', {
        headers: { authorization: `Bearer ${token}` },
      })
      if (response.status === 401) throw new UpstreamUnauthorized() // one forced refresh, then a retry
      if (!response.ok) throw createError({ statusCode: 502 })
      const repos: Array<{ full_name: string }> = await response.json()
      return repos.map((repo) => repo.full_name)
    },
  )
})
```

Return reduced data, never the token. A user who never granted `repo` gets `SCOPE_MISSING`, one whose grant is gone `NEEDS_REAUTH`: ask them to link the account again. The Nuxt module turns such an error, thrown in your route, into its status with `data.code` (`$fetch` errors carry it as `error.data.data.code`); no try/catch needed.

A runnable app with every page above, in memory so it needs no database: [examples/nuxt-minimal](examples/nuxt-minimal).

## Without Nuxt

The core takes a `Request` and returns a `Response`; mount it on any framework that speaks Web standards:

```ts
const response = await auth.handler(request, { ip: clientAddress })
```

Pass the socket address as `ip`: without it every client shares one rate-limit bucket. Behind a proxy (the Nuxt module also passes the socket address, which is then the proxy's), set `ipHeader: { name: 'x-forwarded-for', trustedProxies: 1 }` in `createAuth`, with the number of proxies you run. Until you do, a request that carries `X-Forwarded-For`, `Forwarded` or `X-Real-IP` logs `client_ip.proxy_header_ignored` once: every client then shares the proxy's rate-limit bucket, and one attacker can block sign-in for everybody.

## Mobile and desktop apps

Off by default. Turn it on in `createAuth` and list where a provider sign-in may return to the app:

```ts
native: { enabled: true, redirects: ['com.example.app:/auth'] }, // or an https universal / app link
```

The app sends `x-jba-client: native` on every call, and `Authorization: Bearer <token>` once it has one; it needs no cookie and no `Origin`. Every answer that starts or renews a session carries the token as `sessionToken` in the JSON body: keep it in the Keychain or Keystore and replace it each time.

- **Email and password:** `POST /sign-in/email` answers `{ user, sessionToken }`, or `{ twoFactorRequired, challenge }` for `POST /two-factor/verify`, which answers the token.
- **Provider sign-in:** the app makes its own PKCE pair, opens `/oauth/<provider>/start?redirect=com.example.app:/auth&codeChallenge=<S256 of the verifier>` in the system browser (ASWebAuthenticationSession, Custom Tabs), and receives `com.example.app:/auth?code=…` (or `?error=CODE`). It then calls `POST /oauth/exchange { code, codeVerifier }` within a minute, which answers the token or a two-step challenge. Another app registered for the same scheme may see the redirect but cannot use it without the verifier.
- Your own API routes read the bearer token through `getUserSession` / `auth.api.getSession` as they read the cookie.

A runnable React Native (Expo) app that does all of this, with the Nuxt example as its server: [examples/expo-minimal](examples/expo-minimal).

- **Linking an account** (for the vault): with its bearer token, the app calls `POST /oauth/<provider>/native-link { redirect, codeChallenge, scopes? }` and opens the `url` it answers in the system browser. It gets back `com.example.app:/auth?code=…` and calls `POST /oauth/exchange { code, codeVerifier }` **with its bearer token**, which links the account and answers `{ account, sessionToken }`. Nothing is linked before that exchange, so a start URL that leaks links nothing.


Register each provider's redirect URI as `${baseUrl}${basePath}/oauth/<provider>/callback`. Per-provider facts (scopes, email trust, refresh behaviour, quirks such as Spotify's `127.0.0.1` loopback rule or Microsoft's `xms_edov` claim): [providers](https://github.com/Say-Goodbi/JustBetterAuth/blob/main/ARCHITECTURE.md#oauth).

## Documentation

- [Configuration](https://github.com/Say-Goodbi/JustBetterAuth/blob/main/docs/configuration.md): every option, its default and its bounds: providers, feature switches, sessions and cookies, rate limits, timings, and encryption with your own KMS.
- [Architecture](https://github.com/Say-Goodbi/JustBetterAuth/blob/main/ARCHITECTURE.md): the OAuth flows, the vault, sessions, two-step sign-in, HTTP routes, hooks and the security model.
- [Database](https://github.com/Say-Goodbi/JustBetterAuth/blob/main/ARCHITECTURE.md#database): the `jba_*` tables and the short-lived keys.

## Compared with Better Auth

Checked against better-auth 1.7.7 with its default options, on 2026-10-08: run with code, except the rate-limit row, which was read from its source. The [comparison script](https://github.com/Say-Goodbi/JustBetterAuth/blob/main/scripts/comparison-check.mjs) reproduces them.

|                                          | Better Auth 1.7.7                                                                                            | JustBetterAuth                                                                                                                                                                |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Provider tokens at rest                  | Stored as received, unless `account.encryptOAuthTokens` is set                                               | Always encrypted (AES-256-GCM, row-bound, or your own KMS sealer); no option turns it off                                                                                     |
| Getting a token on the server            | By account row id (or the account cookie); `providerId` is rejected by its schema, with or without a session | `vault.getAccessToken({ userId, provider, accountId? })`, with no request needed                                                                                              |
| Ten concurrent reads of an expired token | Ten refresh requests to the provider, all with the same refresh token                                        | One refresh request; the other calls wait for its result                                                                                                                      |
| Rate limiting                            | Off outside production; in memory unless a secondary storage is set                                          | On for the auth routes in every environment; counted in the `Kv` (Redis in production). The in-memory `Kv` is refused in production unless `acknowledgeSingleInstance` is set. Each rule can be tuned with `rateLimits` |
| Several accounts per provider            | Supported, once `accountLinking.allowDifferentEmails` is on                                                  | Supported; one account per provider is the sign-in identity, the others are for API access                                                                                    |

Better Auth does far more (plugins, passkeys, organizations). Pick JustBetterAuth when your server calls providers on users' behalf and you want the token handling above without configuring it.

## FAQ

**Can it be an OAuth provider for my other apps?** No. It only consumes OAuth.

**Passkeys, organizations, plugins?** Later. The router, storage and hooks leave room for them; nothing is built yet.

**Does it run on edge runtimes?** Not out of the box. The core uses only Web Crypto, `fetch`, `URL`, `Request` and `Response`, but the shipped adapters are Node-only (PostgreSQL and Redis over TCP; migrations and session rotation need a driver with transactions), and so is the default argon2 hasher. On the edge you would bring your own `Storage`, `Kv` and `hasher`.

**Where do my users' profile fields go?** In your own tables, keyed by `user.id`. The library owns only the `jba_*` tables.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Credits

JustBetterAuth emerged from a two-person school project that required OAuth 2.0. We wanted to go further, so we rewrote it from scratch as a standalone library: OAuth 2.1 written by hand, with secure defaults that have no off switch.

Authors:

- Lucien Rivière ([@Say-Goodbi](https://github.com/Say-Goodbi))
- Manny Bray-Mahinc ([@Man-epit](https://github.com/Man-epit))

## License

[MIT](LICENSE)
