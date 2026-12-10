-- migrate:up
-- Existing accounts remain unlimited; only authorised approval/review sets expiry.
ALTER TABLE registered_administrators ADD COLUMN IF NOT EXISTS account_expires_at TIMESTAMPTZ;
-- migrate:down
ALTER TABLE registered_administrators DROP COLUMN IF EXISTS account_expires_at;
