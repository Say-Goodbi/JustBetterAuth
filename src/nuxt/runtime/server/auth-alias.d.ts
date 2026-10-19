// The module creates `#justbetterauth/auth` as a virtual Nitro module that re-exports the app's
// `server/auth.ts`. This file types it for every TypeScript project that imports the runtime.
declare module '#justbetterauth/auth' {
  const auth: import('../../../auth/types').Auth
  export default auth
}
