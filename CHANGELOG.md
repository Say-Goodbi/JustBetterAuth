# Changelog

All notable changes to JustBetterAuth. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [semantic versioning](https://semver.org/): before `1.0`, a minor version may break the API, and the break is listed here under **Changed** or **Removed**.

## Unreleased

## 0.3.0 - 2026-12-07

Configuration: rate limits, timings, feature switches, cookie and session options, and encryption with your own KMS, all documented in `docs/configuration.md`. Every new option defaults to the previous behaviour, so nothing changes for an app that sets none of them.

### Changed

- The `session.revoked` hook's `reason` can now be `session_limit`. A `switch` over the reasons with an exhaustive check needs the new case.

### Added

- `rateLimits` option: change the `limit` and `windowSeconds` of any built-in rate-limit rule by name (`sign-in:ip`, `forgot:address`...), or turn one off with `false`. Unknown names and out-of-range numbers are refused at startup. The rule names are exported as `RATE_RULE_NAMES`. Defaults are unchanged.
- Timing options, each with bounds checked at startup and the old value as default: `http.timeoutMs` (provider calls, 10 s), `vault.lockTtlMs` and `vault.waitMs` (token refresh lock, 30 s and 35 s; the lock must outlast the timeout and the wait must outlast the lock), `oauth.flowTtlSeconds` (provider sign-in or link, 10 min), `twoFactor.challengeTtlSeconds` (second step, 5 min), `native.codeTtlSeconds` and `native.linkTicketTtlSeconds` (1 and 2 min).
- Feature switches: `signUp.enabled: false` for invite-only apps (no password sign-up, no new user from a provider sign-in; `auth.api.createUser` still works), `twoFactor.enabled: false` (no new enrolment, enrolled users unaffected), `twoFactor.backupCodeCount` (5 to 20, default 10), `accountLinking.enabled: false`, and `enabled: false` on any provider factory.
- Session options: `session.sameSite` (`lax` or `strict`), `session.cookieDomain` to share the session with subdomains (the cookie prefix becomes `__Secure-`), and `session.maxPerUser` to cap live sessions per user. The `session.revoked` hook gains the reason `session_limit`.
- `vault: { sealer }`: encrypt provider tokens and two-step secrets with your own `Sealer` (a KMS, an HSM) instead of `keys` from the environment. Exactly one of `keys` and `sealer` is accepted; the sealer is checked at startup.
- `docs/configuration.md`: every option with its default and bounds, linked from the README. `defineAuthConfig()` types a configuration kept in its own file.

## 0.2.0 - 2026-12-07

Native apps can now link provider accounts for the vault, and a React Native (Expo) example shows the whole native API. Nothing changes for apps that leave `native` off.

### Added

- `examples/expo-minimal`: a React Native (Expo) app on the native API: email sign-in with the second step, provider sign-in in the system browser, linking for the vault, and the app's own API called with the bearer token. Its client is plain TypeScript and runs in the test suite against a real server. The Nuxt example turns native support on for it.
- Linking a provider account from a native app: `POST /oauth/:provider/native-link` (bearer session) answers a single-use start URL for the system browser; the callback seals the provider's tokens with the vault key, and `POST /oauth/exchange` with the app's PKCE verifier and the same user's bearer token links the account and renews the session. A leaked start URL links nothing.

### Fixed

- Nuxt: an `AuthError` thrown in an app's own server route (`SCOPE_MISSING`, `NEEDS_REAUTH`, `ACCOUNT_NOT_FOUND` from `auth.vault`) answered a bare `Server Error` with no code and was logged as unhandled. A Nitro plugin now answers its status with `data: { code }`; errors of 500 and above stay hidden.

## 0.1.0 - 2026-12-04

Native app support (bearer session tokens, provider sign-in through the system browser), the security fixes from the November audit and the scalability work. Read the **Behaviour change** entries before upgrading.

### Changed

- ARCHITECTURE.md documents the password-hashing throughput ceiling (roughly 50 to 150 hashes a second per instance on libuv's 4 default threads, shared with DNS lookups), `UV_THREADPOOL_SIZE` and scaling with several instances.
- **Behaviour change:** sign-in allows 30 attempts per 15 minutes per client address instead of 10, and sign-up 20 an hour instead of 5. People behind carrier-grade NAT, a school or an office share one address and were locked out; the per-account wrong-password limits (5 per 15 minutes per account and address, 30 an hour per account) carry most of the protection.
- `POST /sessions/revoke-others` runs the `session.revoked` hooks side by side instead of one after another, so a slow hook no longer delays the response once per session. ARCHITECTURE.md now says hooks run inside the request.
- The vault's refresh lock lives 30 s instead of 15 s, and callers wait up to 35 s for it. A provider call can take its whole 10 s timeout; with the database work after it, a 15 s lock could expire mid-refresh and let a second process refresh with the same refresh token, which providers that rotate refresh tokens answer by revoking the grant.
- Migration 3 (`0003_expiry_indexes.sql`, applied by `migrate()`) indexes the expiry columns of `jba_session` and `jba_verification`, so `cleanup()` no longer scans whole tables. The Drizzle adapter's `cleanup()` deletes in batches of 1000, so a large backlog never holds a long lock. The README now shows how to schedule `cleanup()`: nothing deleted expired rows unless the app called it.
- A second-factor challenge claims each attempt before the code is checked. Wrong answers were counted only after the check, so codes sent all at once on one challenge were all checked; now no more than five are, whatever arrives together.
- The `nuxt` peer dependency now needs `^4.6.4`: earlier 4.x releases have published security advisories (nuxt, `@nuxt/nitro-server`, `@nuxt/vite-builder`). The minimum versions of `jose` and `zod` rise to the current patch releases.
- The OAuth flow cookie holds up to three flows instead of one. Starting a sign-in or link in a second tab no longer breaks the first, and another site sending the browser to `/oauth/:provider/start` no longer wipes out a flow in progress. A callback removes only its own flow from the cookie, and one with an unknown `state` leaves the cookie alone.
- `POST /password/forgot` and `POST /email/send-verification` answer before the emailed link is written. For a registered address they waited for the token write, an unknown one did not, so the response time told the two apart. A failed write is logged as `email.link_failed` (the answer is unchanged, as for a failed email).
- **Behaviour change:** `twoFactor.applyToOAuthSignIn` now defaults to `true`. A user who turned two-step sign-in on is asked for it after a provider sign-in too, not only after a password. Before, a linked sign-in account skipped it, so the second factor was only as strong as the weakest provider. Set `applyToOAuthSignIn: false` to keep the old behaviour; the app's `/two-factor` page must handle the challenge either way.
- Unlinking an account deletes it first and tells the provider afterwards, outside the per-user lock. The provider call could outlast the 10 s lock, so two unlinks at once could both pass the "last way to sign in" check and leave a user with no way to sign in. The `account.unlinked` hook still runs after the provider call.
- Email and password sign-in no longer lets a stranger lock an account: the per-account limit counted every attempt from any address, so five junk tries every 15 minutes kept the owner out. Only wrong passwords count now, 5 per 15 minutes per account and client address, plus 30 an hour per account across all addresses. `RateLimiter` gains `check()`, which tests a limit without counting a hit.

### Added

- Provider sign-in for native apps: `native.redirects` lists where a sign-in may return (an app scheme, an https app link, or loopback http). `/oauth/:provider/start?redirect=…&codeChallenge=…` runs the usual browser-bound flow in the system browser and hands the app a single-use, one-minute code; `POST /oauth/exchange { code, codeVerifier }` checks the app's PKCE pair and answers a session token or a two-step challenge. Errors return to the app as `?error=CODE`. The README has a mobile section.
- With `native.enabled`, a request carrying `x-jba-client: native` (or a bearer token) gets each new session token as `sessionToken` in the JSON body and no cookie: email sign-in, two-factor verify, password change, two-factor confirm and disable. Such a request skips the origin check: it neither reads nor sets a cookie. A browser never receives the token in a body.
- `examples/nuxt-minimal`: a runnable Nuxt app with in-memory storage: sign-up with verification and reset, sign-in, the two-step page, GitHub sign-in and linking, and a server route that calls GitHub through the vault.
- `native: { enabled: true }` in `createAuth` (off by default): a request carrying `Authorization: Bearer <session token>` is authenticated by that header alone, never by a cookie, and skips the origin check. The token is the ordinary opaque session token, so expiry and revocation work as for a cookie. `auth.api.getSession(headers)` and the Nuxt `getUserSession` read it too. First step of native app support.
- A request that carries `X-Forwarded-For`, `Forwarded` or `X-Real-IP` while `ipHeader` is not configured logs `warn client_ip.proxy_header_ignored { header }` once. Behind a proxy the socket address is the proxy's, so every client shared one rate-limit bucket and one attacker could block sign-in for everybody, with nothing in the log. The header is still never trusted.

## 0.0.2 - 2026-10-19

The first releases published to npm (0.0.1 and 0.0.2).

### Changed

- `useAuth().accounts.link(provider, { selectAccount: true })` (and `signIn.oauth`) ask the provider for its account picker; `github()` now sends `prompt=select_account` for it, as Google, Microsoft and Spotify already did. Without it, a person still signed in at the provider is linked again to the same account at once, with no screen.
- Linking an account (`intent=link`) needs a session but no longer a recent sign-in: a linked account only carries data, and making it a sign-in account still needs a recent sign-in. Asking people to sign in again before every link sent them in circles, above all those without a password.
- `PublicUser.hasPassword`: false for a user who signed up through a provider, so an app can ask for a code (two-step changes) or a provider (signing in again) instead of a password they do not have.
- Signing in with an existing OAuth account stores that sign-in's tokens when they grant at least the stored scopes, or when the account is `needs_reauth`, which becomes `active` again. Before, the fresh tokens were dropped, so signing in never repaired a lost connection (and GitHub, which keeps 10 tokens per user and app, revoked the stored one after enough sign-ins).
- **Breaking:** `github()` loses `expiringTokens` and always refreshes: an app with token expiration on at GitHub used to die after 8 hours unless the option matched the setting.
- `GET /oauth/:provider?intent=link` without a session or a recent login now redirects to `pages.error?code=UNAUTHENTICATED|REAUTH_REQUIRED&returnTo=…` instead of answering JSON, since the start is a browser navigation.
- An OAuth callback the provider refused logs `warn oauth.provider_refused { provider, providerError }` (the provider's error code only, never its description), so the generic `OAUTH_PROVIDER_ERROR` page can be diagnosed from the server log.

### Added

- `createAuth`: one validated configuration (Zod), a Web-standard `handler(Request): Response`, `auth.api`, `auth.vault` and `auth.openapi()`.
- OAuth 2.1 client written by hand: authorization code with PKCE S256 on every flow, `state` bound to the browser by a flow cookie, `nonce` and id_token verification with `jose`, the RFC 9207 `iss` check, exact redirect URIs. Sign-in and account linking (`intent=login|link`), several accounts per provider, at most one sign-in account per provider, auto-link only on a trusted email with a pre-account takeover guard.
- Providers: Google, Microsoft, GitHub, Spotify, LinkedIn (sign-in) and generic OIDC from a discovery URL.
- Token vault: AES-256-GCM with versioned keys and AAD `${rowId}:${column}`, `getAccessToken({ userId, provider, accountId? })` with explicit account selection, single-flight refresh with a distributed lock, refresh-token rotation, `needs_reauth`, `withAccessToken` with one retry, `seal`/`open` for the app's own secrets, `reencryptAll` after a key rotation, best-effort revocation at the provider on unlink and user deletion, for providers with a revocation endpoint (Google, GitHub, LinkedIn, OIDC when its discovery lists one; not Microsoft or Spotify).
- Email and password: argon2id, email verification, password reset and change, breached-password check (HIBP k-anonymity), NFKC normalization, generic answers against enumeration.
- TOTP two-factor sign-in with backup codes.
- Sessions: hashed opaque tokens, sliding idle expiry under an absolute cap, rotation on privilege changes, listing and revocation.
- Rate limits per client address (IPv6 by /64) and per identifier, in the Kv store.
- Storage adapters: Drizzle on PostgreSQL (schema and readable SQL migrations, `migrate(db)`), Redis for ephemeral keys, in-memory for tests and single-instance demos; a storage conformance suite.
- Nuxt module: the catch-all handler, `getUserSession` / `requireUserSession` / `requireFreshSession` / `useServerAuth`, the `useAuth()` composable, `useReturnTo()` (a same-site `?returnTo` path, never an open redirect), the `auth` and `guest` route middleware.
- Testing helpers: an in-process mock OAuth provider.
- Typed lifecycle hooks and a `sendEmail` callback.
- `auth.api.createUser` for seeds and scripts: the sign-up's password policy, breach check and hash, no mail.
- A publishable build: ESM JavaScript and declarations in `dist/` (tsdown, one file per source file), selected by `publishConfig.exports` when packed; `check:pack` checks the tarball (only the build and the paperwork, every entry importable outside the workspace, publint and attw clean). The Nuxt module needs only the `nuxt` peer (it imports `nuxt/kit`).
