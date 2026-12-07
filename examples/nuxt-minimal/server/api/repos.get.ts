import { UpstreamUnauthorized } from 'justbetterauth'

// Calls GitHub for the signed-in user with the token from the vault. The token never leaves the server.
// An AuthError (ACCOUNT_NOT_FOUND when GitHub was never linked, SCOPE_MISSING, NEEDS_REAUTH) reaches
// the client as its status with `data.code`: the page asks to link GitHub again.
export default defineEventHandler(async (event) => {
  const { user } = await requireUserSession(event)
  return useServerAuth().vault.withAccessToken(
    { userId: user.id, provider: 'github' },
    async (token) => {
      const response = await fetch('https://api.github.com/user/repos?per_page=5', {
        headers: { authorization: `Bearer ${token}` },
      })
      if (response.status === 401) throw new UpstreamUnauthorized() // one refresh, then a retry
      if (!response.ok) throw createError({ statusCode: 502 })
      const repos: Array<{ full_name: string }> = await response.json()
      return repos.map((repo) => repo.full_name)
    },
  )
})
