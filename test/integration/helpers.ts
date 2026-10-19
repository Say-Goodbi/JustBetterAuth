import { randomBytes } from 'node:crypto'
import { drizzle } from 'drizzle-orm/postgres-js'
import postgres from 'postgres'

export function connect(url: string) {
  const client = postgres(url, { max: 10, onnotice: () => {} })
  return { client, db: drizzle(client), close: () => client.end({ timeout: 5 }) }
}

/** A brand-new empty database, dropped by `drop()`. For tests that need a fresh schema. */
export async function createDatabase(adminUrl: string) {
  const name = `jba_t_${randomBytes(6).toString('hex')}`
  const admin = postgres(adminUrl, { max: 1, onnotice: () => {} })
  await admin.unsafe(`create database ${name}`)
  const url = new URL(adminUrl)
  url.pathname = `/${name}`
  return {
    url: url.toString(),
    async drop() {
      await admin.unsafe(`drop database if exists ${name} with (force)`)
      await admin.end({ timeout: 5 })
    },
  }
}
