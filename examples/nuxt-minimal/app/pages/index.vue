<script setup lang="ts">
definePageMeta({ middleware: 'auth' })
const { user, signOut, accounts } = useAuth()
const repos = ref<string[] | null>(null)
const error = ref('')

async function loadRepos() {
  error.value = ''
  try {
    repos.value = await $fetch<string[]>('/api/repos')
  } catch (caught) {
    // SCOPE_MISSING, NEEDS_REAUTH or ACCOUNT_NOT_FOUND: link GitHub (again)
    error.value = (caught as { data?: { data?: { code?: string } } }).data?.data?.code ?? 'failed'
  }
}

async function leave() {
  await signOut()
  await navigateTo('/login')
}
</script>

<template>
  <main>
    <h1>Hello {{ user?.email }}</h1>
    <button @click="leave">Sign out</button>
    <h2>GitHub</h2>
    <button @click="accounts.link('github', { scopes: ['repo'] })">Link GitHub</button>
    <button @click="loadRepos">Show my repositories</button>
    <p v-if="error">{{ error }}</p>
    <ul v-if="repos">
      <li v-for="repo in repos" :key="repo">{{ repo }}</li>
    </ul>
  </main>
</template>
