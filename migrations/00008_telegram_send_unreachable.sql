-- +goose Up
-- +goose StatementBegin
-- Mark personal Telegram links unreachable after permanent Bot API failures (403 / chat not found).
-- Does not delete the binding; relink / successful refresh clears these fields.
ALTER TABLE user_telegram_links
    ADD COLUMN IF NOT EXISTS delivery_blocked_at TIMESTAMPTZ NULL,
    ADD COLUMN IF NOT EXISTS unreachable_reason TEXT NULL;

-- Optional Telegram message_id snapshot for successful personal sends (audit only).
ALTER TABLE telegram_notification_deliveries
    ADD COLUMN IF NOT EXISTS telegram_message_id BIGINT NULL;

-- Claim / stale-lock recovery for send worker (status=sending).
CREATE INDEX IF NOT EXISTS telegram_notification_deliveries_sending_idx
    ON telegram_notification_deliveries (locked_at)
    WHERE status = 'sending';
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS telegram_notification_deliveries_sending_idx;

ALTER TABLE telegram_notification_deliveries
    DROP COLUMN IF EXISTS telegram_message_id;

ALTER TABLE user_telegram_links
    DROP COLUMN IF EXISTS unreachable_reason,
    DROP COLUMN IF EXISTS delivery_blocked_at;
-- +goose StatementEnd
