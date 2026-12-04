<script setup lang="ts">
const route = useRoute()
</script>

<template>
  <main>
    <h1>Sign-in failed</h1>
    <p>{{ route.query.code }}</p>
    <NuxtLink to="/login">Back</NuxtLink>
  </main>
</template>
