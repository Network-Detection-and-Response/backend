-- +goose Up
-- +goose StatementBegin
-- Personal Telegram notification preferences (1:1 with users).
-- Defaults match approved stage-3 decisions: enabled=true, min_severity=HIGH.
CREATE TABLE user_notification_settings (
    user_id            UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    telegram_enabled   BOOLEAN NOT NULL DEFAULT TRUE,
    min_severity       TEXT NOT NULL DEFAULT 'HIGH'
                           CHECK (min_severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX user_notification_settings_enabled_idx
    ON user_notification_settings (telegram_enabled)
    WHERE telegram_enabled = TRUE;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS user_notification_settings;
-- +goose StatementEnd
