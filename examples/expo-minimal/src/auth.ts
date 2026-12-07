import * as Crypto from 'expo-crypto'
import * as SecureStore from 'expo-secure-store'
import * as WebBrowser from 'expo-web-browser'
import { createAuthClient } from './auth-client'

/** The Nuxt example's server, as this device reaches it (iOS simulator: 127.0.0.1; Android emulator: 10.0.2.2). */
const origin = process.env.EXPO_PUBLIC_API_ORIGIN ?? 'http://127.0.0.1:3000'
/** Must be listed in the server's `native.redirects`; the scheme comes from app.json. */
const redirect = 'jbaexample://auth'
const TOKEN_KEY = 'jba.session'

const base64url = (base64: string) =>
  base64.replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')

export const auth = createAuthClient({
  origin,
  redirect,
  fetch: (input, init) => fetch(input, init),
  tokenStore: {
    get: () => SecureStore.getItemAsync(TOKEN_KEY),
    set: (token) =>
      token === null
        ? SecureStore.deleteItemAsync(TOKEN_KEY)
        : SecureStore.setItemAsync(TOKEN_KEY, token),
  },
  async openAuthSession(url, returnUrl) {
    const result = await WebBrowser.openAuthSessionAsync(url, returnUrl)
    return result.type === 'success' ? result.url : null
  },
  randomVerifier() {
    const bytes = Crypto.getRandomBytes(32)
    return base64url(btoa(String.fromCharCode(...bytes)))
  },
  async challengeOf(verifier) {
    const digest = await Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256, verifier, {
      encoding: Crypto.CryptoEncoding.BASE64,
    })
    return base64url(digest)
  },
})
