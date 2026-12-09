-- +goose Up
-- +goose StatementBegin
-- Command Plane: Backend → Sensor polling, PCAP artifacts, isolation actions (dry-run default).

CREATE TABLE sensor_commands (
    id                UUID PRIMARY KEY,
    sensor_id         TEXT NOT NULL,
    command_type      TEXT NOT NULL
                          CHECK (command_type IN ('pcap_capture', 'isolate_host', 'restore_host')),
    payload           JSONB NOT NULL DEFAULT '{}'::jsonb,
    status            TEXT NOT NULL DEFAULT 'pending'
                          CHECK (status IN (
                              'pending', 'acked', 'running',
                              'succeeded', 'failed', 'cancelled', 'expired'
                          )),
    created_by        UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ NOT NULL,
    acknowledged_at   TIMESTAMPTZ NULL,
    started_at        TIMESTAMPTZ NULL,
    completed_at      TIMESTAMPTZ NULL,
    result            JSONB NULL,
    error             TEXT NULL,
    idempotency_key   TEXT NULL,
    related_incident  UUID NULL REFERENCES incidents(id) ON DELETE SET NULL,
    related_node_id   TEXT NULL,
    CONSTRAINT sensor_commands_ack_order CHECK (
        acknowledged_at IS NULL OR acknowledged_at >= created_at
    ),
    CONSTRAINT sensor_commands_completed_order CHECK (
        completed_at IS NULL OR completed_at >= created_at
    )
);

CREATE UNIQUE INDEX sensor_commands_idempotency_uidx
    ON sensor_commands (sensor_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX sensor_commands_poll_idx
    ON sensor_commands (sensor_id, status, expires_at)
    WHERE status IN ('pending', 'acked', 'running');

CREATE INDEX sensor_commands_created_at_idx
    ON sensor_commands (created_at DESC);

CREATE INDEX sensor_commands_sensor_created_idx
    ON sensor_commands (sensor_id, created_at DESC);

CREATE TABLE sensor_command_audit (
    id           UUID PRIMARY KEY,
    command_id   UUID NOT NULL REFERENCES sensor_commands(id) ON DELETE CASCADE,
    event_type   TEXT NOT NULL,
    actor        TEXT NOT NULL CHECK (actor IN ('operator', 'sensor', 'system')),
    details      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX sensor_command_audit_command_idx
    ON sensor_command_audit (command_id, created_at DESC);

CREATE TABLE pcap_artifacts (
    id             UUID PRIMARY KEY,
    command_id     UUID NOT NULL REFERENCES sensor_commands(id) ON DELETE CASCADE,
    sensor_id      TEXT NOT NULL,
    file_name      TEXT NOT NULL,
    storage_key    TEXT NOT NULL UNIQUE,
    size_bytes     BIGINT NOT NULL CHECK (size_bytes >= 0),
    sha256_hex     TEXT NULL,
    content_type   TEXT NOT NULL DEFAULT 'application/vnd.tcpdump.pcap',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    deleted_at     TIMESTAMPTZ NULL,
    created_by     UUID NULL REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX pcap_artifacts_command_idx ON pcap_artifacts (command_id);
CREATE INDEX pcap_artifacts_expires_idx
    ON pcap_artifacts (expires_at)
    WHERE deleted_at IS NULL;

CREATE TABLE isolation_actions (
    id              UUID PRIMARY KEY,
    command_id      UUID NOT NULL REFERENCES sensor_commands(id) ON DELETE CASCADE,
    sensor_id       TEXT NOT NULL,
    target_ip       INET NOT NULL,
    action          TEXT NOT NULL CHECK (action IN ('isolate', 'restore')),
    mode            TEXT NOT NULL CHECK (mode IN ('dry_run', 'enforce')),
    status          TEXT NOT NULL DEFAULT 'requested'
                        CHECK (status IN (
                            'requested', 'dispatched', 'completed',
                            'failed', 'cancelled', 'expired'
                        )),
    ttl_seconds     INTEGER NOT NULL DEFAULT 300 CHECK (ttl_seconds > 0 AND ttl_seconds <= 3600),
    planned_steps   JSONB NOT NULL DEFAULT '[]'::jsonb,
    result          JSONB NULL,
    created_by      UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL,
    cancelled_at    TIMESTAMPTZ NULL,
    related_incident UUID NULL REFERENCES incidents(id) ON DELETE SET NULL,
    related_node_id  TEXT NULL
);

CREATE INDEX isolation_actions_created_idx ON isolation_actions (created_at DESC);
CREATE INDEX isolation_actions_sensor_idx ON isolation_actions (sensor_id, created_at DESC);
CREATE INDEX isolation_actions_target_idx ON isolation_actions (target_ip);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS isolation_actions;
DROP TABLE IF EXISTS pcap_artifacts;
DROP TABLE IF EXISTS sensor_command_audit;
DROP TABLE IF EXISTS sensor_commands;
-- +goose StatementEnd
