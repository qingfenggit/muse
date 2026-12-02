-- 0002_admin.sql — add the admin flag required for the admin API.
-- Additive only: existing columns and decisions (email-only accounts,
-- recovery resets + clears the vault, PBKDF2 600k) are untouched.
-- There is no self-service elevation endpoint. The first admin is set by
-- operations directly in D1: UPDATE users SET is_admin = 1 WHERE email = ?;
ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0;
