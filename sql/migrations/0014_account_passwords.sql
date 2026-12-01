-- migrate:up
-- Argon2id overrides for self-service password changes and TOTP recovery.
CREATE TABLE IF NOT EXISTS account_passwords (
    username VARCHAR(120) PRIMARY KEY,
    password_hash TEXT NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL
);
REVOKE ALL ON TABLE account_passwords FROM PUBLIC;
-- migrate:down
DROP TABLE IF EXISTS account_passwords;
