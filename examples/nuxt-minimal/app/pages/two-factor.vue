<script setup lang="ts">
// Reached after a password sign-in (from /login) or a provider sign-in (from the server redirect).
const { twoFactor } = useAuth()
const route = useRoute()
const returnTo = useReturnTo()
const code = ref('')
const message = ref('')

async function verify() {
  try {
    await twoFactor.verify({ challenge: String(route.query.challenge ?? ''), code: code.value })
    await navigateTo(returnTo)
  } catch (caught) {
    message.value = (caught as { code?: string }).code ?? 'failed'
  }
}
</script>

<template>
  <main>
    <form @submit.prevent="verify">
      <input v-model="code" inputmode="numeric" autocomplete="one-time-code" placeholder="123456" />
      <button type="submit">Verify</button>
    </form>
    <p v-if="message">{{ message }}</p>
  </main>
</template>
