-- +goose Up
-- +goose StatementBegin
-- Extend stub user_telegram_links for chat delivery without dropping existing rows.
ALTER TABLE user_telegram_links
    ADD COLUMN IF NOT EXISTS telegram_chat_id BIGINT,
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- Incomplete stub rows (no chat id) cannot receive messages; remove them safely.
DELETE FROM user_telegram_links WHERE telegram_chat_id IS NULL;

ALTER TABLE user_telegram_links
    ALTER COLUMN telegram_chat_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS user_telegram_links_user_id_idx
    ON user_telegram_links (user_id);

CREATE INDEX IF NOT EXISTS user_telegram_links_telegram_user_id_idx
    ON user_telegram_links (telegram_user_id);

-- One-time link tokens: store SHA-256 hash only (never the raw token).
CREATE TABLE IF NOT EXISTS telegram_link_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  BYTEA NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT telegram_link_tokens_token_hash_len CHECK (octet_length(token_hash) = 32),
    CONSTRAINT telegram_link_tokens_expires_after_created CHECK (expires_at > created_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS telegram_link_tokens_token_hash_uidx
    ON telegram_link_tokens (token_hash);

CREATE INDEX IF NOT EXISTS telegram_link_tokens_user_id_idx
    ON telegram_link_tokens (user_id);

CREATE INDEX IF NOT EXISTS telegram_link_tokens_active_expiry_idx
    ON telegram_link_tokens (expires_at)
    WHERE used_at IS NULL;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS telegram_link_tokens;

DROP INDEX IF EXISTS user_telegram_links_telegram_user_id_idx;
DROP INDEX IF EXISTS user_telegram_links_user_id_idx;

ALTER TABLE user_telegram_links
    DROP COLUMN IF EXISTS updated_at,
    DROP COLUMN IF EXISTS telegram_chat_id;
-- +goose StatementEnd
