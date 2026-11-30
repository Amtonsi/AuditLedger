ALTER TABLE sessions ADD COLUMN mfa_state text NOT NULL DEFAULT 'password'
    CHECK (mfa_state IN ('password', 'pending', 'verified'));

CREATE INDEX memberships_administrator_user ON memberships (user_id) WHERE role = 'administrator';

CREATE TABLE account_mfa (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret bytea NOT NULL CHECK (octet_length(secret) = 48),
    pending_until timestamptz NOT NULL,
    activated_at timestamptz,
    last_step bigint NOT NULL DEFAULT -1,
    recovery_hashes text[] NOT NULL
);
