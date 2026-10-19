-- Two-factor authentication: one TOTP enrollment per user, and single-use backup codes.

CREATE TABLE jba_two_factor (
  user_id uuid PRIMARY KEY REFERENCES jba_user (id) ON DELETE CASCADE,
  secret_enc bytea NOT NULL,
  enc_key_version smallint NOT NULL,
  confirmed_at timestamptz,
  last_used_step bigint,
  created_at timestamptz NOT NULL
);

CREATE TABLE jba_backup_code (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES jba_user (id) ON DELETE CASCADE,
  code_hash bytea NOT NULL,
  used_at timestamptz,
  CONSTRAINT jba_backup_code_user_hash_unique UNIQUE (user_id, code_hash)
);
