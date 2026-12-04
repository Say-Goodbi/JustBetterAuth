<script setup lang="ts">
// Without ?token= it asks for the email; with it (from the emailed link) it sets a new password.
const { password } = useAuth()
const route = useRoute()
const token = ref('')
const address = ref('')
const newPassword = ref('')
const message = ref('')

onMounted(async () => {
  token.value = String(route.query.token ?? '')
  if (token.value) await navigateTo({ query: {} }, { replace: true })
})

async function send() {
  await password.forgot({ email: address.value })
  message.value = 'If the address has an account, the server log shows a reset link.'
}

async function reset() {
  try {
    await password.reset({ token: token.value, newPassword: newPassword.value })
    await navigateTo('/login')
  } catch (caught) {
    message.value = (caught as { code?: string }).code ?? 'failed'
  }
}
</script>

<template>
  <main>
    <form v-if="token" @submit.prevent="reset">
      <input v-model="newPassword" type="password" autocomplete="new-password" required />
      <button type="submit">Set new password</button>
    </form>
    <form v-else @submit.prevent="send">
      <input v-model="address" type="email" placeholder="Email" required />
      <button type="submit">Send reset link</button>
    </form>
    <p v-if="message">{{ message }}</p>
  </main>
</template>
