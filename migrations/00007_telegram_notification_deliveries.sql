-- +goose Up
-- +goose StatementBegin
-- Per-user personal Telegram delivery jobs created by the outbox fan-out worker.
-- chat_id is a snapshot only; send-time must re-validate against user_telegram_links.
CREATE TABLE telegram_notification_deliveries (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id      UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    chat_id          BIGINT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'pending'
                         CHECK (status IN ('pending', 'sending', 'sent', 'retry', 'cancelled', 'dead')),
    attempts         INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_at        TIMESTAMPTZ NULL,
    last_error       TEXT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT telegram_notification_deliveries_incident_user_uidx UNIQUE (incident_id, user_id)
);

-- Claim queue for the future send worker (pending|retry ready for attempt).
CREATE INDEX telegram_notification_deliveries_pending_idx
    ON telegram_notification_deliveries (status, next_attempt_at)
    WHERE status IN ('pending', 'retry');

CREATE INDEX telegram_notification_deliveries_user_id_idx
    ON telegram_notification_deliveries (user_id);

CREATE INDEX telegram_notification_deliveries_incident_id_idx
    ON telegram_notification_deliveries (incident_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS telegram_notification_deliveries;
-- +goose StatementEnd
