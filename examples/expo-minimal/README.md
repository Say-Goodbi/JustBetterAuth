# JustBetterAuth: minimal mobile example (Expo)

A React Native app on the native API, with the [Nuxt example](../nuxt-minimal) as its server: email and password sign-in with the second step, GitHub sign-in in the system browser, linking GitHub for the vault, and a call to the server's `/api/repos` with the session.

| File | What it shows |
| --- | --- |
| `src/auth-client.ts` | the whole protocol in plain TypeScript: bearer token, `x-jba-client: native`, PKCE, `/oauth/exchange`. The library's test suite runs it against a real server (`test/examples/expo-client.test.ts`) |
| `src/auth.ts` | the client wired to Expo: the token in the Keychain / Keystore (`expo-secure-store`), the system browser (`expo-web-browser`), SHA-256 (`expo-crypto`) |
| `App.tsx` | the screens |

## Run it

1. Start the server: in `../nuxt-minimal`, follow its README. Its `server/auth.ts` already turns native support on and lists this app's redirect, `jbaexample://auth`.
2. Install (Expo SDK 58; `npx expo install --fix` realigns the modules after an SDK upgrade):

   ```sh
   npm install
   ```

3. Run a development build: `npx expo run:ios` or `npx expo run:android`. Expo Go cannot receive the `jbaexample://` redirect.

The iOS simulator reaches the server at `http://127.0.0.1:3000`, the default. On the Android emulator or a phone, set `EXPO_PUBLIC_API_ORIGIN` (`http://10.0.2.2:3000`, or your computer's LAN address) **and** start the server with the same address as `BASE_URL`, since the provider's callback and the link start URL are built from it. For GitHub, register `${BASE_URL}/api/auth/oauth/github/callback`.

## The protocol in five lines

- Every call sends `x-jba-client: native`; once signed in, `Authorization: Bearer <token>`. No cookie, no `Origin`.
- Any answer with `sessionToken` replaces the stored token (sign-in, two-step, link).
- Provider sign-in: open `/oauth/<provider>/start?redirect=…&codeChallenge=…` in the system browser, then `POST /oauth/exchange { code, codeVerifier }`.
- Linking: `POST /oauth/<provider>/native-link` (bearer) answers a start `url` for the system browser, then `POST /oauth/exchange` with the bearer token.
- Your server's own routes read the bearer token through `getUserSession`, as they read the cookie.

In your own app, the server depends on `justbetterauth` from npm, and nothing on the device does: the protocol is plain HTTP.
