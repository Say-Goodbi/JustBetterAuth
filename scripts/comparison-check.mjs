// Hands-on check of the Better Auth claims in ARCHITECTURE.md: default options, GitHub faked in memory.
// Run in a scratch project, outside this workspace: `pnpm add better-auth@1.7.7`, copy this file, `node comparison-check.mjs`
// (set ALLOW_DIFFERENT_EMAILS=1 for the linking variant). It prints what was stored and how many calls reached the provider.
import { betterAuth } from 'better-auth'
import { memoryAdapter } from 'better-auth/adapters/memory'

const counts = { token: 0, refresh: 0 }
const refreshTokensSent = []
let nextUser = 1
const realFetch = globalThis.fetch
globalThis.fetch = async (input, init) => {
  const url = new URL(typeof input === 'string' ? input : (input.url ?? String(input)))
  if (url.host === 'github.com' && url.pathname === '/login/oauth/access_token') {
    const body = String(init?.body ?? '')
    const refresh = body.includes('grant_type=refresh_token')
    counts[refresh ? 'refresh' : 'token']++
    if (refresh) refreshTokensSent.push(new URLSearchParams(body).get('refresh_token'))
    const n = counts.token + counts.refresh
    await new Promise((r) => setTimeout(r, 50)) // a provider takes a moment
    return Response.json({
      access_token: `gho_plain_${n}`,
      refresh_token: `ghr_plain_${n}`,
      expires_in: refresh ? 28800 : -10,
      token_type: 'bearer',
      scope: 'read:user,user:email',
    })
  }
  if (url.host === 'api.github.com' && url.pathname === '/user') {
    const id = nextUser
    return Response.json({
      id: 1000 + id,
      login: `octo${id}`,
      name: `Octo ${id}`,
      email: `octo${id}@example.com`,
      avatar_url: '',
    })
  }
  if (url.host === 'api.github.com' && url.pathname === '/user/emails') {
    return Response.json([{ email: `octo${nextUser}@example.com`, primary: true, verified: true }])
  }
  return realFetch(input, init)
}

const db = { user: [], session: [], account: [], verification: [] }
const auth = betterAuth({
  secret: 'a-test-secret-a-test-secret-a-test-secret',
  baseURL: 'http://localhost:3000',
  database: memoryAdapter(db),
  emailAndPassword: { enabled: true },
  socialProviders: { github: { clientId: 'id', clientSecret: 'secret' } },
  logger: { disabled: true },
  ...(process.env.ALLOW_DIFFERENT_EMAILS
    ? { account: { accountLinking: { allowDifferentEmails: true } } }
    : {}),
})

const cookieJar = (res, jar = new Map()) => {
  for (const c of res.headers.getSetCookie()) {
    const [pair] = c.split(';')
    const i = pair.indexOf('=')
    jar.set(pair.slice(0, i), pair.slice(i + 1))
  }
  return jar
}
const cookieHeader = (jar) => [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
const H = { 'content-type': 'application/json', origin: 'http://localhost:3000' }

async function oauth(path, body, jar) {
  const start = await auth.handler(
    new Request(`http://localhost:3000/api/auth${path}`, {
      method: 'POST',
      headers: { ...H, cookie: cookieHeader(jar) },
      body: JSON.stringify(body),
    }),
  )
  cookieJar(start, jar)
  const { url } = await start.json()
  const state = new URL(url).searchParams.get('state')
  const cb = await auth.handler(
    new Request(`http://localhost:3000/api/auth/callback/github?code=c&state=${state}`, {
      headers: { cookie: cookieHeader(jar) },
    }),
  )
  cookieJar(cb, jar)
  return cb
}

const report = {}

// 1. Sign in with GitHub, default options: what is stored?
nextUser = 1
const jar = new Map()
const cb = await oauth('/sign-in/social', { provider: 'github', callbackURL: '/' }, jar)
report.signInStatus = cb.status
const acc = db.account.find((a) => a.providerId === 'github')
report.storedAccessToken = acc?.accessToken
report.storedRefreshToken = acc?.refreshToken
report.tokensStoredInPlaintext = acc?.accessToken?.startsWith('gho_plain_')

// 2. Account selection: by provider name?
const userId = acc.userId
const signedIn = new Headers({ cookie: cookieHeader(jar) })
for (const [name, call] of [
  ['providerId+userId', { body: { providerId: 'github', userId } }],
  ['providerId+session', { body: { providerId: 'github' }, headers: signedIn }],
  ['accountId+userId', { body: { accountId: acc.id, userId } }],
  ['accountId+session', { body: { accountId: acc.id }, headers: signedIn }],
]) {
  try {
    const r = await auth.api.getAccessToken(call)
    report[`getAccessToken(${name})`] = r?.accessToken ? 'ok' : r
  } catch (e) {
    report[`getAccessToken(${name})`] =
      `${e.status ?? ''} ${e.body?.code ?? ''} ${e.body?.message ?? e.message}`.slice(0, 160)
  }
}

// 3. Ten concurrent reads of an expired token.
acc.accessTokenExpiresAt = new Date(Date.now() - 60_000)
counts.refresh = 0
refreshTokensSent.length = 0
const results = await Promise.allSettled(
  Array.from({ length: 10 }, () =>
    auth.api.getAccessToken({ body: { accountId: acc.id, userId } }),
  ),
)
report.concurrentCalls = 10
report.refreshRequestsToProvider = counts.refresh
report.concurrentFulfilled = results.filter((r) => r.status === 'fulfilled').length
report.distinctTokensReturned = new Set(
  results.filter((r) => r.status === 'fulfilled').map((r) => r.value.accessToken),
).size
report.distinctRefreshTokensSent = new Set(refreshTokensSent).size
report.refreshTokenStoredAfter = db.account.find((a) => a.id === acc.id)?.refreshToken

// 4. A second GitHub account linked to the same user, then each one signs in.
nextUser = 2
const link = await oauth('/link-social', { provider: 'github', callbackURL: '/' }, jar)
report.linkSecondStatus = link.status
report.linkSecondLocation = link.headers.get('location')
report.githubAccountsForUser = db.account
  .filter((a) => a.userId === userId && a.providerId === 'github')
  .map((a) => a.accountId)
for (const n of [1, 2]) {
  nextUser = n
  const fresh = new Map()
  const r = await oauth('/sign-in/social', { provider: 'github', callbackURL: '/' }, fresh)
  const sess = await auth.api.getSession({ headers: new Headers({ cookie: cookieHeader(fresh) }) })
  report[`signInWithGithub${n}`] = {
    status: r.status,
    location: r.headers.get('location'),
    sameUser: sess?.user?.id === userId,
  }
}
report.usersTotal = db.user.length
console.log(JSON.stringify(report, null, 2))
