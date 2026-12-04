<script setup lang="ts">
definePageMeta({ middleware: 'guest' })
const { signIn, signUp } = useAuth()
const returnTo = useReturnTo()
const email = ref('')
const password = ref('')
const message = ref('')

async function register() {
  await signUp({ email: email.value, password: password.value })
  message.value = 'Check the server log for the verification link.'
}

async function login() {
  try {
    const result = await signIn.email({ email: email.value, password: password.value })
    if (result.status === 'two-factor') {
      return navigateTo({ path: '/two-factor', query: { challenge: result.challenge, returnTo } })
    }
    await navigateTo(returnTo)
  } catch (caught) {
    message.value = (caught as { code?: string }).code ?? 'failed'
  }
}
</script>

<template>
  <main>
    <h1>Sign in</h1>
    <form @submit.prevent="login">
      <input v-model="email" type="email" autocomplete="username" placeholder="Email" required />
      <input
        v-model="password"
        type="password"
        autocomplete="current-password"
        placeholder="Password (10+ characters)"
        required
      />
      <button type="submit">Sign in</button>
      <button type="button" @click="register">Create account</button>
    </form>
    <p><NuxtLink to="/reset-password">Forgot password?</NuxtLink></p>
    <button @click="signIn.oauth('github', { returnTo })">Sign in with GitHub</button>
    <p v-if="message">{{ message }}</p>
  </main>
</template>
