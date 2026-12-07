# Configuration

Everything is set in the object passed to `createAuth`. In Nuxt, that object lives in `server/auth.ts`. `createAuth` checks it once, at startup, and throws a `ConfigError` naming each bad option. Secrets are never repeated in that message. A wrong option stops the app from starting, so it never runs with a setting you did not mean.

Every option below except `baseUrl`, `storage`, `kv` and `vault` is optional, and the defaults are the secure choice.

## Keeping the configuration in its own file

`defineAuthConfig` does nothing at runtime. It gives your editor the types, so options complete and typos are flagged as you type:

```ts
// server/auth.config.ts
import { defineAuthConfig } from 'justbetterauth'

export default defineAuthConfig({
  baseUrl: process.env.BASE_URL!,
  // ...
})
```

```ts
// server/auth.ts
import { createAuth } from 'justbetterauth'
import config from './auth.config'

export default createAuth(config)
```

The configuration holds functions (`sendEmail`, hooks, storage) and secrets, so it is TypeScript, not JSON or YAML. Read secrets from environment variables, as the examples do.

## Basics

| Option | Default | What it does |
| --- | --- | --- |
| `baseUrl` | required | The app's origin, such as `https://app.example.com` (no path). On `https` the session cookie gets `Secure` and a `__Host-` prefix. |
| `basePath` | `/api/auth` | Where the auth routes are served. |
| `trustedOrigins` | `[]` | Other origins allowed to send non-GET requests, for example a separate front end. |
| `pages.verifyEmail` | `/verify-email` | The app page that the verification email links to. |
| `pages.resetPassword` | `/reset-password` | The app page that the reset email links to. |
| `pages.twoFactor` | `/two-factor` | Where a provider sign-in sends the browser when it needs the second step. |
| `pages.error` | `/auth-error` | Where a failed provider sign-in lands, with `?code=`. |
| `ipHeader` | none | `{ name: 'x-forwarded-for', trustedProxies: 1 }` behind proxies you control. Without it, rate limits use the socket address, which behind a proxy is the proxy's. |
| `acknowledgeSingleInstance` | `false` | Allows the in-memory storage or Kv with `NODE_ENV=production`. |

## Storage and plug-in points

| Option | What it does |
| --- | --- |
| `storage` | Users, sessions and accounts: `drizzleStorage(db)` from `justbetterauth/drizzle`, or `createMemoryStorage()` for tests. |
| `kv` | Rate limits, locks and short-lived flows: `redisKv(redis)` from `justbetterauth/redis`, or `createMemoryKv()`. |
| `sendEmail(message)` | Delivers verification, reset and notice emails. It is never awaited on the response path. |
| `hooks` | `user.created`, `session.created`, `session.revoked`, `account.linked`, `account.unlinked`, `account.needsReauth`, `password.changed`, `twoFactor.enabled`, `twoFactor.disabled`, and `authorize.signIn`, which runs before a sign-in and refuses it when it throws. |
| `logger(level, event, fields)` | Receives log lines with secrets already redacted. Default: the console (silent when `NODE_ENV=test`). |
| `fetch` | The `fetch` used for every provider call and the breached-password check. |

## Providers

```ts
import { github, google, microsoft, linkedin, spotify, oidc } from 'justbetterauth/providers'

providers: [
  github({ clientId, clientSecret, scopes: ['repo'] }),
  google({ clientId, clientSecret, enabled: process.env.GOOGLE_ON === '1' }),
]
```

- Only the providers in the list exist. Each one serves `/oauth/<id>/start` and `/oauth/<id>/callback`.
- `enabled: false` leaves a provider out as if it were not in the list. This is handy for switching one off from an environment variable.
- `scopes` are added to the provider's defaults.
- `oidc()` connects any OpenID Connect issuer through its discovery URL.

## Email and password

| Option | Default | Bounds |
| --- | --- | --- |
| `emailPassword.enabled` | `true` | `false` removes every email and password route. |
| `emailPassword.requireEmailVerification` | `true` | |
| `emailPassword.minPasswordLength` | `10` | 8 to 128 |
| `emailPassword.maxPasswordLength` | `128` | 8 to 1024 |
| `emailPassword.breachedPasswordCheck` | `'hibp'` | `false` to skip the Have I Been Pwned check |
| `emailPassword.verificationTtlSeconds` | `86400` (1 day) | at least 60 |
| `emailPassword.resetTtlSeconds` | `3600` (1 hour) | at least 60 |
| `emailPassword.hasher` | argon2id (19 MiB, t=2) | Any `PasswordHasher`, or `createArgon2Hasher({ memoryCost, timeCost, parallelism })` |

## Feature switches

| Option | Default | When off |
| --- | --- | --- |
| `signUp.enabled` | `true` | Invite-only. There is no `/sign-up/email`, and a provider sign-in for an unknown address is refused (`SIGN_IN_REFUSED`). Create users with `auth.api.createUser`. |
| `accountLinking.enabled` | `true` | Providers only sign users in. `intent=link` and native linking answer 404, so the vault holds login accounts only. A provider sign-in still joins an existing user when the provider vouches for the address. |
| `twoFactor.enabled` | `true` | No new enrolment. Users already enrolled still answer the second step and can turn it off. |

A switched-off route answers 404 and is left out of `auth.openapi()`.

## Sessions

| Option | Default | Bounds and notes |
| --- | --- | --- |
| `session.idleTtlSeconds` | `604800` (7 days) | Ends the session after this long without a request. At least 60. |
| `session.absoluteTtlSeconds` | `2592000` (30 days) | Hard cap, whatever the activity. At least `idleTtlSeconds`. |
| `session.freshSeconds` | `600` | How long a sign-in counts as recent for sensitive actions. |
| `session.cookieName` | `jba_session` | `__Host-` is added on https (`__Secure-` with `cookieDomain`). |
| `session.sameSite` | `'lax'` | `'strict'` withholds the cookie on every arrival from another site. That includes the return from a provider: the first page after a provider sign-in loads signed out. |
| `session.cookieDomain` | none | Shares the session with subdomains, for example `example.com` for `app.` and `api.`. It must cover the host of `baseUrl`. Every subdomain then receives the token. |
| `session.maxPerUser` | no cap | 1 to 1000. A new sign-in ends the least recently used sessions beyond it, and `session.revoked` runs with `reason: 'session_limit'`. |

## Two-step sign-in (TOTP)

| Option | Default | Bounds |
| --- | --- | --- |
| `twoFactor.issuer` | the host of `baseUrl` | The name shown in authenticator apps, up to 100 characters. |
| `twoFactor.applyToOAuthSignIn` | `true` | `false` leaves the second step to the provider on provider sign-ins. |
| `twoFactor.challengeTtlSeconds` | `300` | 60 to 1800 |
| `twoFactor.backupCodeCount` | `10` | 5 to 20 |

## Rate limits

Every limit is a named rule, counted in the Kv. `rateLimits` changes a rule's `limit` (1 to 1,000,000) and `windowSeconds` (1 to 7 days), or turns the rule off with `false`:

```ts
rateLimits: {
  'sign-in:ip': { limit: 100 },           // the window stays 15 minutes
  'sign-up:ip': { limit: 5, windowSeconds: 86_400 },
  'oauth-start:ip': false,                // only behind a gateway that limits for you
}
```

| Rule | Default | Counts |
| --- | --- | --- |
| `sign-in:ip` | 30 / 15 min | sign-in attempts per client address |
| `sign-in:email-ip` | 5 / 15 min | wrong passwords per account and address |
| `sign-in:email` | 30 / hour | wrong passwords per account |
| `sign-up:ip` | 20 / hour | sign-ups per address |
| `sign-up:address` | 3 / hour | sign-up emails per email address |
| `email-send:ip`, `email-send:address` | 10 and 3 / hour | verification emails |
| `email-verify:ip` | 20 / hour | verification link checks |
| `forgot:ip`, `forgot:address` | 10 and 3 / hour | reset emails |
| `reset:ip` | 20 / hour | password resets |
| `change:user` | 5 / 15 min | password changes |
| `mfa-verify:ip`, `mfa-verify:user` | 20 / 5 min and 20 / 15 min | second-step answers |
| `two-factor-enable:user`, `two-factor-confirm:user` | 5 / hour and 10 / 15 min | enrolment |
| `two-factor-disable:user`, `two-factor-codes:user` | 5 / 15 min and 5 / hour | turning off, new backup codes |
| `oauth-start:ip`, `oauth-callback:ip` | 30 / minute each | provider sign-ins |
| `oauth-exchange:ip` | 30 / minute | native hand-off exchanges |
| `native-link:user` | 20 / hour | native link starts |

An unknown name is refused at startup. The list is exported as `RATE_RULE_NAMES`.

## Timings

| Option | Default | Bounds |
| --- | --- | --- |
| `http.timeoutMs` | `10000` | 1000 to 60000. Applies to every provider call (token, keys, userinfo, revoke). |
| `vault.lockTtlMs` | `30000` | 5000 to 300000. Must exceed `http.timeoutMs`, so a refresh finishes before its lock lapses. |
| `vault.waitMs` | `35000` | Must exceed `lockTtlMs`, so a waiter outlives a holder that died. |
| `oauth.flowTtlSeconds` | `600` | 60 to 3600. Time to finish a provider sign-in or link. |
| `native.codeTtlSeconds` | `60` | 10 to 300. The one-time code handed to a native app. |
| `native.linkTicketTtlSeconds` | `120` | 30 to 600. A native link's start URL. |

## Encryption (the vault)

Provider tokens and two-step secrets are encrypted at rest, each bound to its own database row and column.

**With keys** (the default way), AES-256-GCM with versioned keys:

```ts
vault: {
  keys: { 1: process.env.VAULT_KEY_1!, 2: process.env.VAULT_KEY_2! }, // openssl rand -base64 32
  activeKeyVersion: 2, // new writes use key 2; auth.vault.reencryptAll() moves old rows to it
}
```

**With your own sealer:** the key stays in a KMS and never sits in the app's environment.

```ts
import type { Sealer } from 'justbetterauth'

vault: { sealer: kmsSealer }
```

A `Sealer` has four members:

- `activeKeyVersion`, from 1 to 32767;
- `seal({ rowId, column, plaintext })`, which answers `{ ciphertext, keyVersion }`;
- `open({ rowId, column, ciphertext, keyVersion })`, which answers the plaintext;
- `needsReencrypt(keyVersion)`.

It **must** use `${rowId}:${column}` as AEAD additional data. Otherwise a database writer could move a ciphertext onto another user's row and have it open there. Calling a KMS on every `open` is slow and billed, so use envelope encryption. Here is a sketch with AWS KMS:

```ts
import { DecryptCommand, KMSClient } from '@aws-sdk/client-kms'
import { createSealer } from 'justbetterauth'

// The data key was generated once with GenerateDataKey and stored encrypted (base64) in config.
// KMS decrypts it at startup; values are then sealed locally with AES-256-GCM and the same AAD rule.
const kms = new KMSClient({})
const { Plaintext } = await kms.send(
  new DecryptCommand({ CiphertextBlob: Buffer.from(process.env.VAULT_DATA_KEY_ENC!, 'base64') }),
)
export const kmsSealer = createSealer({
  keys: { 1: Buffer.from(Plaintext!).toString('base64') },
  activeKeyVersion: 1,
})
```

Exactly one of `keys` and `sealer` is accepted. There is no algorithm option on purpose. The question is where the key lives, not how values are encrypted.

## Native apps

| Option | Default | What it does |
| --- | --- | --- |
| `native.enabled` | `false` | Accepts `Authorization: Bearer <session token>` and answers new tokens in the body. |
| `native.redirects` | `[]` | The exact app addresses (`com.example.app:/auth`, an https app link, a loopback address) that a native sign-in may return to. |

See the README's mobile section and `examples/expo-minimal`.

## Nuxt module

In `nuxt.config.ts`, under `justbetterauth`:

| Option | Default | |
| --- | --- | --- |
| `basePath` | `/api/auth` | Must match `basePath` in `createAuth`. |
| `loginRoute` | `/login` | Where `auth` middleware sends anonymous visitors. |
| `homeRoute` | `/` | Where `guest` middleware sends signed-in users. |
