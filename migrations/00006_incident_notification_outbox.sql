-- +goose Up
-- +goose StatementBegin
-- Transactional outbox for personal Telegram notification fan-out (worker in later stages).
CREATE TABLE incident_notification_outbox (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id      UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_type       TEXT NOT NULL DEFAULT 'incident.created',
    payload          JSONB NOT NULL DEFAULT '{}'::jsonb,
    status           TEXT NOT NULL DEFAULT 'pending'
                         CHECK (status IN ('pending', 'processing', 'processed', 'failed')),
    attempts         INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_at        TIMESTAMPTZ NULL,
    locked_by        TEXT NULL,
    processed_at     TIMESTAMPTZ NULL,
    last_error       TEXT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT incident_notification_outbox_event_uidx UNIQUE (incident_id, event_type)
);

CREATE INDEX incident_notification_outbox_pending_idx
    ON incident_notification_outbox (status, next_attempt_at)
    WHERE status IN ('pending', 'failed');

CREATE INDEX incident_notification_outbox_incident_id_idx
    ON incident_notification_outbox (incident_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS incident_notification_outbox;
-- +goose StatementEnd
