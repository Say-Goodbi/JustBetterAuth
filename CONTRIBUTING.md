# Contributing

## Setup

Node `^22.18` or `>=24.12`, and pnpm (the version is pinned in `packageManager`; `corepack enable pnpm` installs it).

```sh
pnpm install
pnpm test          # unit tests
pnpm typecheck
```

## Integration tests

They run against real PostgreSQL 17 and Redis 8. They create a throwaway database and run `FLUSHDB`, so they only accept loopback hosts and Redis logical database 15 (see `test/integration/guards.ts`).

```sh
docker run -d --rm --name jba-pg -e POSTGRES_USER=dashboard -e POSTGRES_PASSWORD=dashboard -e POSTGRES_DB=dashboard -p 127.0.0.1:55432:5432 postgres:17
docker run -d --rm --name jba-redis -p 127.0.0.1:56379:6379 redis:8
pnpm test:integration
docker rm -f jba-pg jba-redis
```

Those ports and credentials are the defaults of the test setup. To use other services, set `TEST_DATABASE_URL` and `TEST_REDIS_URL` (Redis must select database 15, e.g. `redis://127.0.0.1:6379/15`).

## Before opening a pull request

CI runs the following; run it locally first:

```sh
pnpm typecheck && pnpm test
pnpm check:migrations   # after changing a migration: pnpm gen:migrations
pnpm check:pack         # builds, packs, imports every entry, runs publint and attw
pnpm check:size         # the core stays under its size budget
pnpm audit --prod
```

## Rules

- **OAuth 2.1 is written by hand.** No Better Auth, Auth0, Passport, Auth.js or openid-client-style libraries. Allowed helpers: Web Crypto / Node `crypto`, `jose`, an argon2 implementation, `zod`.
- **Secure defaults have no off switch** (token encryption, PKCE S256, session rotation, CSRF origin check). Do not add an option to disable one.
- **Never log or return tokens or keys.** Tests mock provider HTTP and email; they never call a real provider.
- Keep it simple: no feature nobody needs yet. Passkeys, plugins and organizations are planned; leave the documented seams and build nothing more.
- Add a test with every change in behaviour, and a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md) for anything a user can see. The docs ([ARCHITECTURE.md](ARCHITECTURE.md), the README) describe the current state: fix them in the same change.
- Commit prefixes: `add:`, `fix:`, `docs:`, `refactor:`, `test:`.

## Releasing (maintainers)

1. Set the version in `package.json` and move the "Unreleased" notes of [CHANGELOG.md](CHANGELOG.md) under that version and date. Commit on `main`.
2. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.
3. CI runs every job on the tag, checks that the tag equals the `package.json` version, then publishes to npm (provenance is recorded automatically). Nothing is published if a job fails.

CI publishes with [npm trusted publishing](https://docs.npmjs.com/trusted-publishers): no token is stored anywhere. One-time setup:

1. Publish the first version by hand, because npm only lets you configure a trusted publisher on a package that exists: `pnpm pack` then `npm publish justbetterauth-X.Y.Z.tgz --access public`, logged in as the owner.
2. On npmjs.com, open the package, **Settings**, **Trusted Publisher**, choose GitHub Actions and enter: owner `Say-Goodbi`, repository `JustBetterAuth`, workflow file `ci.yml`. Leave the environment empty.
3. From then on, every `vX.Y.Z` tag publishes from CI. For tighter security, afterwards set the package's publishing access to "Require two-factor authentication and disallow tokens".

## Security issues

Do not open a public issue: see [SECURITY.md](SECURITY.md).
