<script setup lang="ts">
// The emailed link opens this page with ?token=: drop it from the address bar, then POST it.
const { email } = useAuth()
const route = useRoute()
const status = ref('Verifying...')

onMounted(async () => {
  const token = String(route.query.token ?? '')
  await navigateTo({ query: {} }, { replace: true })
  try {
    await email.verify({ token })
    status.value = 'Email verified. You can sign in.'
  } catch (caught) {
    status.value = (caught as { code?: string }).code ?? 'failed'
  }
})
</script>

<template>
  <main>
    <p>{{ status }}</p>
    <NuxtLink to="/login">Sign in</NuxtLink>
  </main>
</template>
