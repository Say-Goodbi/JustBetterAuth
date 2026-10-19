// Packs the package the way it would be published and checks the tarball: only the built files and
// the paperwork, every export present and importable from a copy outside the workspace, and publint
// and attw clean. `pnpm pack` builds first (prepack). Exits non-zero listing every problem.
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const work = mkdtempSync(join(tmpdir(), 'jba-pack-'))
const problems = []
/** The source files tsdown builds (see tsdown.config.ts). */
const shippable = (file) =>
  file.endsWith('.ts') && !file.endsWith('.d.ts') && !/\.(test|spec)\.ts$/.test(file)
const run = (command, args, options = {}) =>
  execFileSync(command, args, { cwd: root, encoding: 'utf8', stdio: 'pipe', ...options })

try {
  run('pnpm', ['pack', '--pack-destination', work])
  const tarball = join(
    work,
    readdirSync(work).find((file) => file.endsWith('.tgz')),
  )
  const files = run('tar', ['-tzf', tarball])
    .split('\n')
    .filter(Boolean)
    .map((file) => file.replace(/^package\//, ''))

  // What may ship: the build, the SQL migrations, the paperwork. The build is exactly one .js and
  // one .d.ts per shippable source file (not a declaration, not a test): an extra file (a leaked
  // test, a bundled node_modules) or a missing one (a runtime file the Nuxt module loads) fails.
  const built = new Set()
  for (const source of readdirSync(join(root, 'src'), { recursive: true })) {
    if (!shippable(source)) continue
    const base = `dist/${source.replace(/\\/g, '/').slice(0, -'.ts'.length)}`
    built.add(`${base}.js`).add(`${base}.d.ts`)
  }
  const other =
    /^(migrations\/\d{4}_\w+\.sql|README\.md|LICENSE|CHANGELOG\.md|SECURITY\.md|package\.json)$/
  for (const file of files) {
    if (!built.has(file) && !other.test(file))
      problems.push(`unexpected file in the tarball: ${file}`)
  }
  for (const file of built) {
    if (!files.includes(file)) problems.push(`missing from the tarball: ${file}`)
  }
  for (const required of [
    'README.md',
    'LICENSE',
    'CHANGELOG.md',
    'SECURITY.md',
    'migrations/0001_init.sql',
  ]) {
    if (!files.includes(required)) problems.push(`missing from the tarball: ${required}`)
  }

  // npm shows the paperwork outside this repository: a link may not climb out of the package.
  for (const file of files.filter((file) => file.endsWith('.md'))) {
    const text = run('tar', ['-xzOf', tarball, `package/${file}`])
    for (const [, target] of text.matchAll(/\]\((\.\.\/[^)]*)\)/g))
      problems.push(`${file} links outside the package: ${target}`)
  }

  // The published manifest: every export is built JavaScript with its types, and present.
  const pkg = JSON.parse(run('tar', ['-xzOf', tarball, 'package/package.json']))
  const targets = []
  for (const [subpath, target] of Object.entries(pkg.exports ?? {})) {
    if (subpath.includes('*')) continue
    if (typeof target !== 'object' || !target.import || !target.types) {
      problems.push(`export ${subpath} needs "types" and "import" conditions`)
      continue
    }
    for (const file of [target.types, target.import]) {
      if (!files.includes(file.replace(/^\.\//, '')))
        problems.push(`export ${subpath}: ${file} is not in the tarball`)
    }
    if (!target.import.endsWith('.js'))
      problems.push(`export ${subpath} must point at built JavaScript`)
    targets.push(subpath)
  }

  // Every package a built file imports (code or types) is declared, so a consumer's strict
  // installer provides it; only Nitro's `#` aliases and Node built-ins come from elsewhere.
  const declared = new Set([
    ...Object.keys(pkg.dependencies ?? {}),
    ...Object.keys(pkg.peerDependencies ?? {}),
  ])
  const undeclared = new Set()
  for (const file of built) {
    const code = run('tar', ['-xzOf', tarball, `package/${file}`])
    for (const [, name] of code.matchAll(
      /(?:from|import)\s*\(?\s*["']((?:@[\w.-]+\/)?[\w-][\w.-]*)(?:\/[^"']*)?["']/g,
    )) {
      if (!declared.has(name)) undeclared.add(`${name} (${file})`)
    }
  }
  for (const entry of undeclared) problems.push(`imported but not a dependency or peer: ${entry}`)

  // Import every entry from a copy outside the workspace. Its dependencies and peers are linked
  // from this package's node_modules; the Nuxt runtime only loads inside a Nuxt build.
  const app = join(work, 'app')
  mkdirSync(join(app, 'node_modules'), { recursive: true })
  run('tar', ['-xzf', tarball, '-C', work])
  symlinkSync(join(work, 'package'), join(app, 'node_modules', 'justbetterauth'))
  for (const dependency of [
    ...Object.keys(pkg.dependencies ?? {}),
    ...Object.keys(pkg.peerDependencies ?? {}),
  ]) {
    const source = join(root, 'node_modules', dependency)
    const link = join(app, 'node_modules', dependency)
    if (!existsSync(source)) continue
    mkdirSync(dirname(link), { recursive: true })
    symlinkSync(source, link)
  }
  // Symlinked packages resolve their own imports from where they really are; the tarball copy
  // lives in `work`, so give it the same node_modules.
  symlinkSync(join(app, 'node_modules'), join(work, 'package', 'node_modules'))
  for (const subpath of targets) {
    if (subpath === './nuxt/server') continue // imports '#justbetterauth/auth', which only Nitro provides
    const specifier = `justbetterauth${subpath.slice(1)}`
    try {
      run(
        process.execPath,
        ['--input-type=module', '-e', `await import(${JSON.stringify(specifier)})`],
        { cwd: app },
      )
    } catch (error) {
      problems.push(
        `import("${specifier}") failed: ${String(error.stderr || error.message)
          .split('\n')
          .slice(0, 4)
          .join(' ')}`,
      )
    }
  }

  for (const [tool, args] of [
    ['publint', ['--strict', tarball]],
    ['attw', [tarball, '--profile', 'esm-only', '--format', 'ascii']],
  ]) {
    try {
      run('pnpm', ['exec', tool, ...args])
    } catch (error) {
      problems.push(`${tool} failed:\n${error.stdout}${error.stderr}`)
    }
  }

  if (!readFileSync(join(work, 'package', 'LICENSE'), 'utf8').includes('MIT'))
    problems.push('LICENSE is not MIT')
} catch (error) {
  problems.push(`could not pack: ${error.stderr || error.message}`)
} finally {
  rmSync(work, { recursive: true, force: true })
}

if (problems.length) {
  console.error(`check-pack: ${problems.length} problem(s)\n- ${problems.join('\n- ')}`)
  process.exit(1)
}
console.log(
  'check-pack: the tarball holds only the build and the paperwork, and every entry imports',
)
