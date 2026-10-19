import { defineConfig } from 'tsdown'

// One file out per file in: dist/ mirrors src/, so the Nuxt module finds its runtime next to it
// (`./runtime/...`) the same way in the workspace (TypeScript source) and in the published package.
export default defineConfig({
  // Tests live in test/; one put under src/ is still never built or shipped.
  entry: ['src/**/*.ts', '!src/**/*.d.ts', '!src/**/*.{test,spec}.ts'],
  unbundle: true,
  format: 'esm',
  platform: 'neutral',
  target: 'node22',
  dts: true,
  sourcemap: false,
  clean: true,
  // Provided by the app's Nuxt and Nitro build: the `#` aliases, and h3, which Nitro resolves to the
  // app's own copy (a second, bundled h3 would not share its event types). Node built-ins are used
  // only by the Nuxt module, at build time.
  deps: { neverBundle: [/^#/, /^node:/, 'h3'] },
})
