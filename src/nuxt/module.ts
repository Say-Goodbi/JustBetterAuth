import { existsSync } from 'node:fs'
import {
  addImports,
  addRouteMiddleware,
  addServerHandler,
  addServerImports,
  addServerPlugin,
  addServerTemplate,
  addTypeTemplate,
  createResolver,
  defineNuxtModule,
  useLogger,
} from 'nuxt/kit'
import { join } from 'node:path'
import type { NuxtModule } from 'nuxt/schema'

export interface ModuleOptions {
  /** Where the auth routes are mounted. Must equal `basePath` in `createAuth`. Default `/api/auth`. */
  basePath: string
  /** Where the `auth` route middleware sends anonymous visitors. Default `/login`. */
  loginRoute: string
  /** Where the `guest` route middleware sends signed-in users. Default `/`. */
  homeRoute: string
}

export interface PublicRuntimeConfig {
  basePath: string
  loginRoute: string
  homeRoute: string
}

/**
 * Nuxt integration: mounts the auth handler at `basePath`, adds server utilities
 * (`getUserSession`, `requireUserSession`, `requireFreshSession`, `useServerAuth`), the client composable
 * `useAuth()` and the route middleware `auth` and `guest`. The app provides the instance in
 * `server/auth.ts` (default export of `createAuth(...)`). Nothing in the library's core imports Nuxt;
 * this file and `runtime/` are the only places that do.
 */
const module: NuxtModule<ModuleOptions> = defineNuxtModule<ModuleOptions>({
  meta: { name: 'justbetterauth', configKey: 'justbetterauth', compatibility: { nuxt: '>=4.0.0' } },
  defaults: { basePath: '/api/auth', loginRoute: '/login', homeRoute: '/' },
  setup(options, nuxt) {
    const logger = useLogger('justbetterauth')
    const resolver = createResolver(import.meta.url)

    for (const route of [options.loginRoute, options.homeRoute]) {
      if (!route.startsWith('/') || route.startsWith('//')) {
        throw new Error(`justbetterauth: route "${route}" must be a path starting with a single /`)
      }
    }
    if (!/^\/[A-Za-z0-9/_-]*[A-Za-z0-9_-]$/.test(options.basePath)) {
      throw new Error(
        `justbetterauth: basePath "${options.basePath}" must start with / and must not end with /`,
      )
    }

    const authFile = ['ts', 'mts', 'js', 'mjs']
      .map((extension) => join(nuxt.options.serverDir, `auth.${extension}`))
      .find(existsSync)
    if (!authFile) {
      throw new Error(
        'justbetterauth: create server/auth.ts with `export default createAuth({ ... })` ' +
          `(looked in ${nuxt.options.serverDir})`,
      )
    }

    // The runtime is TypeScript source inside the package: have Nuxt compile it.
    nuxt.options.build.transpile.push(resolver.resolve('./runtime'))

    const publicConfig: PublicRuntimeConfig = {
      basePath: options.basePath,
      loginRoute: options.loginRoute,
      homeRoute: options.homeRoute,
    }
    nuxt.options.runtimeConfig.public.justbetterauth = publicConfig

    // Server: the app's instance under a stable alias, the catch-all handler, the utilities.
    // The app's instance as a virtual Nitro module, so the runtime never needs to know where it lives.
    addServerTemplate({
      filename: '#justbetterauth/auth',
      getContents: () =>
        `export { default } from ${JSON.stringify(authFile.replace(/\\/g, '/'))}\n`,
    })

    addServerHandler({
      route: `${options.basePath}/**`,
      handler: resolver.resolve('./runtime/server/handler'),
    })
    // An AuthError thrown in the app's own routes answers its code instead of a bare "Server Error".
    addServerPlugin(resolver.resolve('./runtime/server/plugins/auth-errors'))
    addServerImports(
      ['getUserSession', 'requireUserSession', 'requireFreshSession', 'useServerAuth'].map(
        (name) => ({
          name,
          from: resolver.resolve('./runtime/server/utils/auth'),
        }),
      ),
    )

    // Client: the composable and the two route middleware.
    addImports(
      ['useAuth', 'useReturnTo'].map((name) => ({
        name,
        from: resolver.resolve('./runtime/app/composables/useAuth'),
      })),
    )
    addRouteMiddleware({ name: 'auth', path: resolver.resolve('./runtime/app/middleware/auth') })
    addRouteMiddleware({ name: 'guest', path: resolver.resolve('./runtime/app/middleware/guest') })

    // Types for the alias and for `event.context`, in the app and in the server project.
    addTypeTemplate(
      {
        filename: 'types/justbetterauth.d.ts',
        getContents: () => `declare module 'h3' {
  interface H3EventContext {
    /** Set by \`getUserSession\`: the signed-in user and session, or null. */
    jbaSessionKey?: string
    jbaSession?: Awaited<ReturnType<import('${resolver.resolve('../auth/types')}').Auth['api']['getSession']>>
  }
}
export {}
`,
      },
      { nuxt: true, nitro: true },
    )

    logger.info(`auth routes at ${options.basePath}/**, instance from ${authFile}`)
  },
})

export default module
