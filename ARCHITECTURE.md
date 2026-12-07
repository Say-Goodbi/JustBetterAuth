# JustBetterAuth architecture

How the library works inside: the flows, the vault, sessions and the security model. For installing and configuring it, see the [README](README.md).

JustBetterAuth handles sign-up and sign-in (email and password, OAuth 2.1, TOTP two-step), sessions, and a **token vault**: the server can call a provider on a user's behalf at any time, without a request from that user.

## Layout

| Export                            | Contents                                                                                                 |
| --------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `justbetterauth`                  | `createAuth`, errors, types                                                                              |
| `justbetterauth/providers`        | `google`, `microsoft`, `github`, `spotify`, `linkedin`, `oidc` (any issuer, from its discovery document) |
| `justbetterauth/drizzle`          | Postgres schema, `migrate()`, storage adapter                                                            |
| `justbetterauth/redis`, `/memory` | short-lived key store (`Kv`); in-memory storage for tests                                                |
| `justbetterauth/nuxt`             | Nuxt module: the handler at `/api/auth/**`, `useAuth()`, `getUserSession`, route middleware              |
| `justbetterauth/testing`          | a mock OAuth provider and the storage conformance suite                                                  |

The core takes a Web `Request` and returns a `Response`. Runtime dependencies: `jose` and `zod`; everything else (AES-GCM, hashing, TOTP, PKCE) is Web Crypto. OAuth is implemented by hand: no auth framework or flow library. Secure defaults have no switch to turn them off; the one exception is a rate-limit rule (`rateLimits`), for apps behind a gateway that limits for them.

## OAuth

- Authorization Code with **PKCE S256 on every flow**, always as a confidential client. Never an authorization server.
- `state` is single-use (read and deleted from the `Kv`) and bound to the browser: the flow cookie holds a second secret whose hash is in the flow record, so a callback opened in another browser fails (login CSRF).
- `nonce` and id_token verification (`jose`, provider key sets cached and refetched at most once a minute), the RFC 9207 `iss` check, exact redirect URIs (`${APP_BASE_URL}/api/auth/oauth/<provider>/callback`), a same-site `returnTo` only.
- Outbound provider calls never follow redirects, time out after 10 s (`http.timeoutMs`, 1 to 60 s) and read at most 1 MiB. A provider's error reaches the user as a code, never its description.

**Sign-in decision**, first match wins:

1. The provider account is linked and marked as a way to sign in: sign that user in. Its tokens replace the stored ones when they grant at least the stored scopes, or when the stored ones are dead (`needs_reauth`), so signing in again repairs a lost connection.
2. It is linked for data only: refused (`ACCOUNT_NOT_LOGIN_IDENTITY`).
3. The provider vouches for the email and it matches a user: linked and signed in, with the takeover guard below. A user with two-step sign-in is never linked this way.
4. The email matches but the provider does not vouch for it: refused (`EMAIL_EXISTS_UNTRUSTED`).
5. Otherwise a new user (verified only if the provider vouches for the email).

**Linking** (`intent=link`) adds an account to the signed-in user: several per provider, at most one per provider used to sign in. It needs a session, not a recent sign-in; making the account a way to sign in does.

**Native apps** (`native.enabled`): a start with `redirect` (exactly one of `native.redirects`) and the app's own S256 `codeChallenge` runs the same browser-bound flow in the system browser, for sign-in only. Instead of a session cookie, the callback stores a single-use code for one minute and redirects to `redirect?code=…` (errors to `redirect?error=CODE`). `POST /oauth/exchange { code, codeVerifier }` spends the code on the first try, checks the verifier against the challenge, then answers a session token, or a two-step challenge when the user has one. To link, the app first asks `POST /oauth/:provider/native-link` (bearer session) for a two-minute single-use start URL naming the user, since the system browser has no session. The callback then links nothing: it seals the provider's identity and tokens with the vault key (AAD bound to the user) and hands back a code. The exchange needs the verifier and the same user's bearer token, stores the account and renews the session. A leaked start URL therefore cannot attach someone else's provider account.

**Takeover guard:** when a vouched-for sign-in matches a user whose email was never verified (someone may have registered the address first), that user's password, sessions, links, other accounts, two-step secrets and profile are wiped before the real owner takes it over.

| Provider     | Identity        | Email trusted when                  | Refresh                                |
| ------------ | --------------- | ----------------------------------- | -------------------------------------- |
| Google       | id_token `sub`  | `email_verified`                    | yes, offline access asked when linking |
| Microsoft    | `${tid}:${oid}` | `xms_edov` is true                  | rotates; tenant configurable           |
| GitHub       | numeric user id | primary and verified                | when the app has expiring tokens on    |
| Spotify      | user id         | never                               | rotates                                |
| LinkedIn     | id_token `sub`  | `email_verified`                    | sign-in only                           |
| Generic OIDC | `sub`           | `email_verified`, unless configured | per issuer                             |

## Vault

`auth.vault.getAccessToken({ userId, provider, accountId? })` and `withAccessToken(…)` give a fetcher a valid token, from any process, with no session needed.

- **Encryption:** AES-256-GCM, fresh 96-bit IV, versioned keys from the environment (`VAULT_KEYS`), additional data `${rowId}:${column}` so a ciphertext moved to another row or column does not open. `reencryptAll()` migrates to a new key. `seal` and `open` serve the app's own secrets (the users' API keys).
- **Your own sealer:** `vault: { sealer }` replaces `keys` with the app's own encryption, typically a KMS (AWS KMS, Google Cloud KMS, HashiCorp Vault) so the key never sits in the app's environment. The library hands it `rowId` and `column` and stores what it answers with its `keyVersion` (1 to 32767). The sealer must use `${rowId}:${column}` as AEAD additional data, or a database writer can move a ciphertext to another row. There is no algorithm switch: the choice is where the key lives, not how values are encrypted. A KMS call per `open` is slow and billed: use envelope encryption (the KMS decrypts a data key once, values are sealed locally with it).
- **Refresh:** single-flight per account: one in-process promise plus a distributed lock in the `Kv`, and the row read again under the lock. Ten concurrent reads of an expired token make one refresh request. A rotated refresh token is stored before the lock is released; a refused one marks the account `needs_reauth`, only if nobody refreshed it meanwhile.
- **Selection and scopes:** an account is chosen explicitly when a user has several; a token missing a widget's scope is `SCOPE_MISSING` before any provider call.
- Unlinking or deleting a user revokes the grant at the provider (best effort). Tokens are never returned by the API, put in hooks, errors or logs.

## Sessions

- 32 random bytes in an `HttpOnly`, `SameSite=Lax` cookie (`__Host-` and `Secure` on https); only its SHA-256 is stored. Sliding idle expiry under an absolute cap; listable and revocable.
- `session.sameSite: 'strict'` withholds the cookie on every arrival from another site, including the redirect back from a provider: the first page after a provider sign-in then loads signed out until the next navigation. `session.cookieDomain` shares the cookie with subdomains; it must cover the host of `baseUrl`, and the prefix becomes `__Secure-` (a `__Host-` cookie cannot carry a Domain). Every subdomain then receives the session token: only share it with subdomains you trust as much as the app.
- `session.maxPerUser` caps live sessions per user: a new sign-in ends the least recently used beyond the cap (`session.revoked` hook with `reason: 'session_limit'`). Two sign-ins at the same instant may leave one session over the cap until the next sign-in.
- A new token on sign-in, completing two-step, password change or reset, linking, and turning two-step on or off. A reset or a password change ends every other session.
- **Recent sign-in:** password change, two-step changes, choosing a sign-in account and unlinking need a session created in the last `session.freshSeconds` (default 10 minutes); otherwise `REAUTH_REQUIRED` and the app asks to confirm it is you.
- **CSRF:** every non-GET request must carry an `Origin` equal to the app's (or `Sec-Fetch-Site: same-origin`). The app's own API applies the same rule.
- **Native apps** (`native.enabled`, off by default): a request with `Authorization: Bearer <session token>` is authenticated by that header alone, never by a cookie, and skips the origin check, since a browser never attaches that header on its own. The token is the same opaque session token: same expiry, same revocation. `auth.api.getSession(headers)` reads it too. A native request (a bearer header, or `x-jba-client: native` before it has a token) gets every new session token as `sessionToken` in the JSON body instead of a cookie: sign-in, the second step, password change, turning two-step on or off. The app keeps it in the Keychain or Keystore and replaces it each time one comes back. A browser never receives the token in a body.

## Passwords and two-step

- argon2id (at least OWASP's minimum, raised on sign-in when the parameters change), 10-128 characters, no composition rules, NFKC-normalized. Optional breached-password check (Have I Been Pwned, by hash prefix).
- **Feature switches:** `signUp.enabled: false` (invite-only: no `/sign-up/email`, and a provider sign-in for an unknown address is `SIGN_IN_REFUSED`; `auth.api.createUser` still works), `twoFactor.enabled: false` (no new enrolment; enrolled users still verify and can turn it off), `accountLinking.enabled: false` (`intent=link` and native linking answer 404; a provider sign-in still joins a user whose address it vouches for), `enabled: false` on a provider. A switched-off route answers 404 and leaves the OpenAPI document.
- Sign-up, forgot-password and resend always answer the same, and an unknown email still pays a full hash: no enumeration by answer or timing.
- TOTP (RFC 6238, 6 digits, ±1 step, a step accepted once), secret sealed in the vault; ten single-use backup codes (about 79 bits each), shown once. Turning it off or making new codes needs the password, or a code for an account without one.

### Throughput

Each argon2id hash (19 MiB, t=2) takes tens of milliseconds and runs on libuv's threadpool, which has 4 threads by default: one instance handles roughly 50 to 150 sign-ins, sign-ups, password changes or resets a second. Requests beyond that wait in the pool's queue. The same pool serves the DNS lookups of outgoing `fetch` calls (token refreshes, id_token keys, the breached-password check), so a burst of sign-ins also delays them.

- Raise the pool to the instance's cores before Node starts: `UV_THREADPOOL_SIZE=8 node .output/server/index.mjs`. Setting it from inside the app is too late once the pool has started.
- Past that, run more instances: sessions live in PostgreSQL and limits and locks in the `Kv`, so instances share nothing in memory.
- Lowering the argon2 parameters buys speed with security; keep at least OWASP's minimum.

## Rate limits

Fixed windows in the `Kv`, per client address (IPv6 by /64) and per identifier: sign-in 30 per 15 min per address (people behind one NAT share it), and wrong passwords only: 5 per 15 min per account and address, 30 an hour per account (so a stranger who knows the address cannot lock its owner out); sign-up 20 an hour per address; mail 3 an hour per address; OAuth start 30 a minute. Answers carry `Retry-After`. The client address is the socket's unless the app declares how many proxies it trusts.

Each rule has a name (`sign-in:ip`, `forgot:address`...; the list is exported as `RATE_RULE_NAMES`). The `rateLimits` option changes a rule's `limit` and `windowSeconds`, or turns it off with `false`; an unknown name or an out-of-range number is refused at startup. Turning off an IP or account rule removes that brute-force protection: do it only behind a gateway that limits for you.

## Logging

One redacting logger: values under keys like `token`, `secret`, `password`, `cookie`, `code`, `state`, and anything shaped like a JWT, never reach the output.

## Database

PostgreSQL (needs `citext`). The library owns the `jba_*` tables; an app's own tables can reference `jba_user(id)`. `migrate(db)` applies the numbered SQL in `migrations/` (embedded in `migrations.generated.ts`), in one transaction under an advisory lock, records them in `jba_migrations`, and refuses a database newer than the library. Shipped migrations are never edited. The Drizzle definitions mirror the SQL, and drift tests compare them with a real database.

```
jba_user           id uuid pk, email citext unique, email_verified_at, name, image,
                   password_hash (argon2id, null = no password), two_factor_enabled, created_at, updated_at
jba_account        one linked third-party account
                   id uuid pk (generated before insert: it is the encryption AAD), user_id fk cascade,
                   provider, provider_account_id, email, email_trusted, label, is_login_identity,
                   scopes text[], access_token_enc bytea, refresh_token_enc bytea, enc_key_version,
                   expires_at, status (active | needs_reauth | revoked), profile jsonb, last_refreshed_at
                   UNIQUE (provider, provider_account_id)
                   UNIQUE (user_id, provider) WHERE is_login_identity
jba_session        id, user_id fk cascade, token_hash bytea unique (SHA-256 of the cookie),
                   expires_at (sliding), absolute_expires_at, ip inet, user_agent,
                   mfa_verified_at, amr text[]; indexed on both expiry columns
jba_verification   single-use emailed tokens: type (verify_email | reset_password), token_hash,
                   expires_at, consumed_at; indexed on expires_at and on consumed_at where set
jba_two_factor     user_id pk, secret_enc, enc_key_version, confirmed_at, last_used_step
jba_backup_code    id, user_id, code_hash, used_at; UNIQUE (user_id, code_hash)
```

A user always keeps one way to sign in: a password or a sign-in account (`LAST_LOGIN_METHOD`). `auth.api.cleanup()` deletes expired sessions and expired or used links, in batches; the app schedules it.

Short-lived keys live in the `Kv` (Redis prefixes them with `jba:`):

| Key | Contents | Lifetime |
| --- | --- | --- |
| `flow:{state}` | OAuth flow: PKCE verifier, nonce, intent, return path | 10 min (`oauth.flowTtlSeconds`), read once |
| `mfa:{challenge}`, `mfa-attempts:{challenge}` | pending two-step sign-in and its attempt count | 5 min (`twoFactor.challengeTtlSeconds`) |
| `native-code:{code}` | a native app's finished sign-in or link (a link's tokens sealed): user, provider, PKCE challenge | 1 min (`native.codeTtlSeconds`), read once |
| `native-link:{ticket}` | a native link's start: user, provider, redirect, PKCE challenge | 2 min (`native.linkTicketTtlSeconds`), read once |
| `lock:refresh:{account}` | single-flight token refresh | 30 s (`vault.lockTtlMs`; must exceed `http.timeoutMs`, and `vault.waitMs` must exceed it) |
| `jwks:{uri}` | provider signing keys | 1 h |
| `rl:*`, `mfa-failures:*` | rate limits | per window |

Losing the `Kv` signs nobody out (sessions are in Postgres): only sign-ins and two-step challenges in progress restart.

## HTTP routes

Mounted under the app's base path (`/api/auth` by default in the Nuxt module). JSON in and out; every non-GET request passes the origin check.

| Route                                                                          | Purpose                                                                   |
| ------------------------------------------------------------------------------ | ------------------------------------------------------------------------- |
| `POST /sign-up/email`, `POST /sign-in/email`, `POST /sign-out`, `GET /session` | email and password; sign-in answers with a two-step challenge when needed |
| `POST /email/send-verification`, `POST /email/verify`                          | email confirmation                                                        |
| `POST /password/forgot`, `/password/reset`, `/password/change`                 | password recovery and change                                              |
| `GET /oauth/:provider/start`, `GET /oauth/:provider/callback`                  | OAuth sign-in (`intent=login`) and linking (`intent=link`)                |
| `POST /oauth/exchange`, `POST /oauth/:provider/native-link`                    | native apps only: finish a sign-in or link; start a link                  |
| `GET /accounts`, `PATCH /accounts/:id`, `DELETE /accounts/:id`                 | linked accounts: rename, use to sign in, unlink                           |
| `GET /sessions`, `DELETE /sessions/:id`, `POST /sessions/revoke-others`        | sessions                                                                  |
| `POST /two-factor/enable`, `/confirm`, `/verify`, `/disable`, `/backup-codes`  | two-step sign-in                                                          |

The same operations exist on the server as `auth.api` (`getSession`, `listAccounts`, `unlinkAccount`, `revokeAllSessions`, `createUser`, `deleteUser`, `cleanup`…), and `auth.openapi()` describes the routes for an OpenAPI document.

## Hooks

`user.created`, `session.created`, `session.revoked`, `account.linked`, `account.unlinked`, `account.needsReauth`, `authorize.signIn` (can refuse a sign-in), `password.changed`, `twoFactor.enabled`, `twoFactor.disabled`. Hook payloads never contain a token or a secret; a failing hook is logged and does not break the request, except `authorize.signIn`. Hooks run inside the request and the response waits for them: hand slow work (emails, webhooks, analytics) to a queue instead of awaiting it. When one action fires a hook several times, as revoking every other session does, those calls run side by side.

## Compared with Better Auth

Measured against better-auth 1.7.7 with default options and a faked GitHub (`scripts/comparison-check.mjs`):

|                                                  | Better Auth (defaults)            | JustBetterAuth                               |
| ------------------------------------------------ | --------------------------------- | -------------------------------------------- |
| Provider tokens at rest                          | plaintext unless an option is set | always encrypted                             |
| Token for a user and provider, without a request | not possible by provider          | `vault.getAccessToken({ userId, provider })` |
| Ten concurrent reads of an expired token         | ten refresh requests              | one                                          |
| Rate limits outside production                   | off                               | on                                           |

## Known limitations

- Someone can register another person's address with their own password; they cannot sign in until the address is verified, and a reset or a vouched-for sign-in takes it back.
- Reset and verification links are not unique per user in the database: two simultaneous requests can leave two live links, each single-use and short-lived.
- The in-memory storage is for tests and single-instance demos only; production refuses it unless acknowledged.
