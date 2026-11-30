ALTER TABLE users ADD COLUMN disabled_at timestamptz;
ALTER TABLE sessions ADD COLUMN last_seen_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX sessions_user_expiry ON sessions(user_id, expires_at);
CREATE INDEX audit_events_account_recent ON audit_events(user_id, created_at DESC, id DESC)
    WHERE project_id IS NULL;
