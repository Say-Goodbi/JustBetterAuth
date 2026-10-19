// Fails when the core entry (`justbetterauth`, without the adapters, providers, testing kit and
// Nuxt module, which are separate entries) grows past its budget once bundled, minified and gzipped.
// Dependencies and peers are left out: they are the app's to pay for. See docs/testing.md.
import { readFileSync } from 'node:fs'
import { gzipSync } from 'node:zlib'
import { fileURLToPath } from 'node:url'
import { build } from 'rolldown'

const BUDGET = 40 * 1024

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
const external = Object.keys({ ...pkg.dependencies, ...pkg.peerDependencies })

const { output } = await build({
  input: fileURLToPath(new URL('../src/index.ts', import.meta.url)),
  platform: 'node',
  external: (id) =>
    id.startsWith('node:') || external.some((dep) => id === dep || id.startsWith(`${dep}/`)),
  output: { format: 'esm', minify: true, codeSplitting: false },
  write: false,
})
const code = output.map((chunk) => chunk.code ?? '').join('')
const size = gzipSync(code, { level: 9 }).length
const kb = (bytes) => `${(bytes / 1024).toFixed(1)} kB`

if (size > BUDGET) {
  console.error(`core is ${kb(size)} min+gzip, over its ${kb(BUDGET)} budget`)
  process.exit(1)
}
console.log(`core is ${kb(size)} min+gzip (budget ${kb(BUDGET)})`)
