import {
  bigint,
  boolean,
  check,
  customType,
  index,
  inet,
  jsonb,
  pgTable,
  smallint,
  text,
  timestamp,
  unique,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core'
import { sql } from 'drizzle-orm'

// Drizzle definitions of the tables created by migrations/*.sql. The SQL is the source of truth;
// a test compares the two so they cannot drift. Export these from your own schema barrel if you use
// drizzle-kit, so one `generate` sees both your tables and JustBetterAuth's.

const bytea = customType<{ data: Uint8Array; driverData: Uint8Array }>({
  dataType: () => 'bytea',
  // postgres.js and node-postgres both want a Buffer for bytea parameters.
  toDriver: (value) => (typeof Buffer === 'undefined' ? value : Buffer.from(value)),
  fromDriver: (value) => new Uint8Array(value),
})

const citext = customType<{ data: string }>({ dataType: () => 'citext' })

const timestamptz = (name: string) => timestamp(name, { withTimezone: true, mode: 'date' })

export const jbaUser = pgTable('jba_user', {
  id: uuid('id').primaryKey(),
  email: citext('email').notNull().unique(),
  emailVerifiedAt: timestamptz('email_verified_at'),
  name: text('name'),
  image: text('image'),
  passwordHash: text('password_hash'),
  twoFactorEnabled: boolean('two_factor_enabled').notNull().default(false),
  createdAt: timestamptz('created_at').notNull(),
  updatedAt: timestamptz('updated_at').notNull(),
})

export const jbaAccount = pgTable(
  'jba_account',
  {
    id: uuid('id').primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => jbaUser.id, { onDelete: 'cascade' }),
    provider: text('provider').notNull(),
    providerAccountId: text('provider_account_id').notNull(),
    email: text('email'),
    emailTrusted: boolean('email_trusted').notNull().default(false),
    label: text('label').notNull(),
    isLoginIdentity: boolean('is_login_identity').notNull().default(false),
    scopes: text('scopes')
      .array()
      .notNull()
      .default(sql`'{}'`),
    accessTokenEnc: bytea('access_token_enc').notNull(),
    refreshTokenEnc: bytea('refresh_token_enc'),
    encKeyVersion: smallint('enc_key_version').notNull(),
    expiresAt: timestamptz('expires_at'),
    status: text('status').notNull().default('active'),
    profile: jsonb('profile')
      .$type<Record<string, unknown>>()
      .notNull()
      .default(sql`'{}'`),
    createdAt: timestamptz('created_at').notNull(),
    updatedAt: timestamptz('updated_at').notNull(),
    lastRefreshedAt: timestamptz('last_refreshed_at'),
  },
  (table) => [
    unique('jba_account_provider_account_unique').on(table.provider, table.providerAccountId),
    uniqueIndex('jba_account_login_identity_unique')
      .on(table.userId, table.provider)
      .where(sql`${table.isLoginIdentity}`),
    index('jba_account_user_provider_idx').on(table.userId, table.provider),
    check(
      'jba_account_status_check',
      sql`${table.status} in ('active', 'needs_reauth', 'revoked')`,
    ),
  ],
)

export const jbaSession = pgTable(
  'jba_session',
  {
    id: uuid('id').primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => jbaUser.id, { onDelete: 'cascade' }),
    tokenHash: bytea('token_hash').notNull().unique(),
    expiresAt: timestamptz('expires_at').notNull(),
    absoluteExpiresAt: timestamptz('absolute_expires_at').notNull(),
    createdAt: timestamptz('created_at').notNull(),
    lastSeenAt: timestamptz('last_seen_at').notNull(),
    ip: inet('ip'),
    userAgent: text('user_agent'),
    mfaVerifiedAt: timestamptz('mfa_verified_at'),
    amr: text('amr')
      .array()
      .notNull()
      .default(sql`'{}'`),
  },
  (table) => [
    index('jba_session_user_idx').on(table.userId),
    index('jba_session_expires_idx').on(table.expiresAt),
    index('jba_session_absolute_expires_idx').on(table.absoluteExpiresAt),
  ],
)

export const jbaVerification = pgTable(
  'jba_verification',
  {
    id: uuid('id').primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => jbaUser.id, { onDelete: 'cascade' }),
    type: text('type').notNull(),
    tokenHash: bytea('token_hash').notNull().unique(),
    expiresAt: timestamptz('expires_at').notNull(),
    consumedAt: timestamptz('consumed_at'),
    createdAt: timestamptz('created_at').notNull(),
  },
  (table) => [
    index('jba_verification_user_idx').on(table.userId),
    index('jba_verification_expires_idx').on(table.expiresAt),
    index('jba_verification_consumed_idx')
      .on(table.consumedAt)
      .where(sql`${table.consumedAt} is not null`),
    check('jba_verification_type_check', sql`${table.type} in ('verify_email', 'reset_password')`),
  ],
)

export const jbaTwoFactor = pgTable('jba_two_factor', {
  userId: uuid('user_id')
    .primaryKey()
    .references(() => jbaUser.id, { onDelete: 'cascade' }),
  secretEnc: bytea('secret_enc').notNull(),
  encKeyVersion: smallint('enc_key_version').notNull(),
  confirmedAt: timestamptz('confirmed_at'),
  lastUsedStep: bigint('last_used_step', { mode: 'number' }),
  createdAt: timestamptz('created_at').notNull(),
})

export const jbaBackupCode = pgTable(
  'jba_backup_code',
  {
    id: uuid('id').primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => jbaUser.id, { onDelete: 'cascade' }),
    codeHash: bytea('code_hash').notNull(),
    usedAt: timestamptz('used_at'),
  },
  (table) => [unique('jba_backup_code_user_hash_unique').on(table.userId, table.codeHash)],
)

export const jbaTables = {
  jbaUser,
  jbaAccount,
  jbaSession,
  jbaVerification,
  jbaTwoFactor,
  jbaBackupCode,
}
