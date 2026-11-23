-- TOTP second factor (CASA 3.3.1). Admin mode requires a code from it. The
-- secret is AES-GCM sealed like the other *_iv/*_encrypted pairs; a row with
-- enabled_at NULL is an enrolment that was started but never confirmed.
-- last_used_step makes each code single-use; failed_attempts, lockouts and
-- locked_until cap guessing.
CREATE TABLE IF NOT EXISTS user_totp (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_iv TEXT NOT NULL,
    secret_encrypted TEXT NOT NULL,
    enabled_at TIMESTAMPTZ,
    last_used_step BIGINT NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    -- Locks since the last good code; each one doubles the next lock.
    lockouts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- One-time recovery codes for when the authenticator is lost. Only a SHA-256
-- of each code is stored; the codes are shown once, at enrolment.
CREATE TABLE IF NOT EXISTS user_totp_recovery_codes (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_user_totp_recovery_codes_user_id
    ON user_totp_recovery_codes(user_id);
