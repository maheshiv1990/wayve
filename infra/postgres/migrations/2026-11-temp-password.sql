-- Temporary passwords. Same block as in init.sql; the backend also applies it at
-- boot (startup.rs), so this file is for applying it by hand ahead of a deploy.
-- Existing accounts keep the default (false), so nobody is locked out.
--
-- Idempotent.
BEGIN;

-- Temporary passwords (CASA 1.1.2): a password an admin set for someone else
-- (account creation, member password reset). While password_change_required is
-- true the account's sessions can only change the password, and the password
-- stops working at temp_password_expires_at. Both clear when the user chooses
-- their own. See backend/crates/wayve-server/src/temp_password.rs.
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_change_required BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS temp_password_expires_at TIMESTAMPTZ;

COMMIT;
