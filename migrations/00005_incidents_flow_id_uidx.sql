-- +goose Up
-- +goose StatementBegin
-- Prevent duplicate incidents for the same persisted flow (application HasIncidentForFlowID
-- alone is racy under concurrent scoring). Safe only when no duplicate non-null flow_id rows exist.
CREATE UNIQUE INDEX IF NOT EXISTS incidents_flow_id_uidx
    ON incidents (flow_id)
    WHERE flow_id IS NOT NULL;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS incidents_flow_id_uidx;
-- +goose StatementEnd
