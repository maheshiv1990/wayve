-- Session revocation. Same block as in init.sql; the backend also applies it at
-- boot (startup.rs), so this file is for applying it by hand ahead of a deploy.
--
-- Idempotent.
BEGIN;

-- Session revocation (CASA 2.2.1, 2.2.2): a session JWT stops working before its
-- exp when revoked. tokens_valid_after ends every token issued before it (iat),
-- except the session named in session_keep_jti (the one that changed the
-- password stays signed in). revoked_sessions holds single logged-out tokens
-- (jti) until they would have expired anyway. See
-- backend/crates/wayve-server/src/session_revocation.rs.
ALTER TABLE users ADD COLUMN IF NOT EXISTS tokens_valid_after TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS session_keep_jti TEXT;
CREATE TABLE IF NOT EXISTS revoked_sessions (
    jti TEXT PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_revoked_sessions_expires ON revoked_sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_revoked_sessions_user ON revoked_sessions (user_id);

COMMIT;
