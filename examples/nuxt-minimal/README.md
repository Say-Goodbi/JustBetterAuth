# JustBetterAuth: minimal Nuxt example

Email and password sign-up with verification and reset, a second step when it is on, GitHub sign-in and linking, and one server route that calls GitHub with the token from the vault.

Storage is in memory so the example runs with nothing else installed; everything is lost on restart. For PostgreSQL and Redis, see the [quick start](../../README.md#quick-start-nuxt-drizzle-postgresql-redis).

```sh
cp .env.example .env    # then fill VAULT_KEY_1 (openssl rand -base64 32)
pnpm install --ignore-workspace
pnpm dev                # http://127.0.0.1:3000
```

No mail server: verification and reset links are printed in the server log. Open them in the browser.

GitHub is optional: create an OAuth app with the callback `http://127.0.0.1:3000/api/auth/oauth/github/callback` and fill `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`.

| File | What it shows |
| --- | --- |
| `server/auth.ts` | `createAuth` with the in-memory adapters, a provider and a `sendEmail` that logs |
| `server/api/repos.get.ts` | the vault: `withAccessToken` for the signed-in user |
| `app/pages/login.vue` | sign-up, sign-in, the two-step answer, provider sign-in |
| `app/pages/verify-email.vue`, `reset-password.vue` | the pages the emailed links open |
| `app/pages/two-factor.vue`, `auth-error.vue` | the pages the library redirects to |

In your own app, depend on `justbetterauth` from npm instead of `link:../..`.
