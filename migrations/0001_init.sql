-- JustBetterAuth schema, version 1. Applied by migrate(); safe to read and to copy into your own
-- migration tool. Tables are prefixed jba_ so they live next to your own.

CREATE EXTENSION IF NOT EXISTS citext;

CREATE TABLE jba_user (
  id uuid PRIMARY KEY,
  email citext NOT NULL UNIQUE,
  email_verified_at timestamptz,
  name text,
  image text,
  password_hash text,
  two_factor_enabled boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);

CREATE TABLE jba_account (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES jba_user (id) ON DELETE CASCADE,
  provider text NOT NULL,
  provider_account_id text NOT NULL,
  email text,
  email_trusted boolean NOT NULL DEFAULT false,
  label text NOT NULL,
  is_login_identity boolean NOT NULL DEFAULT false,
  scopes text[] NOT NULL DEFAULT '{}',
  access_token_enc bytea NOT NULL,
  refresh_token_enc bytea,
  enc_key_version smallint NOT NULL,
  expires_at timestamptz,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'needs_reauth', 'revoked')),
  profile jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  last_refreshed_at timestamptz,
  CONSTRAINT jba_account_provider_account_unique UNIQUE (provider, provider_account_id)
);

-- At most one sign-in identity per user and provider.
CREATE UNIQUE INDEX jba_account_login_identity_unique
  ON jba_account (user_id, provider) WHERE is_login_identity;
CREATE INDEX jba_account_user_provider_idx ON jba_account (user_id, provider);

CREATE TABLE jba_session (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES jba_user (id) ON DELETE CASCADE,
  token_hash bytea NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL,
  ip inet,
  user_agent text,
  mfa_verified_at timestamptz,
  amr text[] NOT NULL DEFAULT '{}'
);

CREATE INDEX jba_session_user_idx ON jba_session (user_id);

CREATE TABLE jba_verification (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES jba_user (id) ON DELETE CASCADE,
  type text NOT NULL CHECK (type IN ('verify_email', 'reset_password')),
  token_hash bytea NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL
);

CREATE INDEX jba_verification_user_idx ON jba_verification (user_id);
