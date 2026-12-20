-- +goose Up
-- +goose StatementBegin
-- Preserve live production dashboard, Sensor ingestion and Telegram fan-out after 00010.
-- Historical telemetry moves from the system legacy org to a non-system production org.
-- Existing users become members. New registrants keep isolated personal organizations.
-- No user, flow, incident or Telegram rows are deleted.

INSERT INTO organizations (
    id, name, slug, status, owner_user_id, is_system, created_at, updated_at
)
SELECT
    '00000000-0000-4000-8000-000000000002',
    'Production',
    'production',
    'active',
    (SELECT id FROM users ORDER BY created_at ASC, id ASC LIMIT 1),
    FALSE,
    now(),
    now()
WHERE NOT EXISTS (
    SELECT 1 FROM organizations WHERE id = '00000000-0000-4000-8000-000000000002'
);

-- First existing user is OWNER; remaining existing users keep operator access as ADMIN.
INSERT INTO organization_memberships (
    id, organization_id, user_id, role, status, created_at, updated_at
)
SELECT
    gen_random_uuid(),
    '00000000-0000-4000-8000-000000000002',
    u.id,
    CASE
        WHEN u.id = (SELECT id FROM users ORDER BY created_at ASC, id ASC LIMIT 1) THEN 'OWNER'
        ELSE 'ADMIN'
    END,
    'active',
    now(),
    now()
FROM users u
WHERE NOT EXISTS (
    SELECT 1
    FROM organization_memberships m
    WHERE m.organization_id = '00000000-0000-4000-8000-000000000002'
      AND m.user_id = u.id
);

-- Move bootstrap / historical devices first so later FKs stay valid.
UPDATE devices
SET organization_id = '00000000-0000-4000-8000-000000000002',
    updated_at = now()
WHERE organization_id = '00000000-0000-4000-8000-000000000001';

UPDATE device_api_keys
SET organization_id = '00000000-0000-4000-8000-000000000002'
WHERE organization_id = '00000000-0000-4000-8000-000000000001';

UPDATE device_enrollment_tokens
SET organization_id = '00000000-0000-4000-8000-000000000002'
WHERE organization_id = '00000000-0000-4000-8000-000000000001';

UPDATE network_flows
SET organization_id = '00000000-0000-4000-8000-000000000002'
WHERE organization_id = '00000000-0000-4000-8000-000000000001';

UPDATE incidents
SET organization_id = '00000000-0000-4000-8000-000000000002'
WHERE organization_id = '00000000-0000-4000-8000-000000000001';

UPDATE sensor_commands
SET organization_id = '00000000-0000-4000-8000-000000000002'
WHERE organization_id = '00000000-0000-4000-8000-000000000001';

UPDATE pcap_artifacts
SET organization_id = '00000000-0000-4000-8000-000000000002'
WHERE organization_id = '00000000-0000-4000-8000-000000000001';

UPDATE isolation_actions
SET organization_id = '00000000-0000-4000-8000-000000000002'
WHERE organization_id = '00000000-0000-4000-8000-000000000001';

UPDATE security_audit_log
SET organization_id = '00000000-0000-4000-8000-000000000002'
WHERE organization_id = '00000000-0000-4000-8000-000000000001';

-- Rewrite org-scoped topology IDs created by 00010: {legacyOrg}/{localID} -> {prodOrg}/{localID}.
ALTER TABLE network_edges DROP CONSTRAINT IF EXISTS network_edges_source_node_id_fkey;
ALTER TABLE network_edges DROP CONSTRAINT IF EXISTS network_edges_target_node_id_fkey;

UPDATE network_edges
SET organization_id = '00000000-0000-4000-8000-000000000002',
    source_node_id = regexp_replace(
        source_node_id,
        '^00000000-0000-4000-8000-000000000001/',
        '00000000-0000-4000-8000-000000000002/'
    ),
    target_node_id = regexp_replace(
        target_node_id,
        '^00000000-0000-4000-8000-000000000001/',
        '00000000-0000-4000-8000-000000000002/'
    )
WHERE organization_id = '00000000-0000-4000-8000-000000000001';

UPDATE network_nodes
SET organization_id = '00000000-0000-4000-8000-000000000002',
    id = regexp_replace(
        id,
        '^00000000-0000-4000-8000-000000000001/',
        '00000000-0000-4000-8000-000000000002/'
    )
WHERE organization_id = '00000000-0000-4000-8000-000000000001';

ALTER TABLE network_edges
    ADD CONSTRAINT network_edges_source_node_id_fkey
        FOREIGN KEY (source_node_id) REFERENCES network_nodes(id),
    ADD CONSTRAINT network_edges_target_node_id_fkey
        FOREIGN KEY (target_node_id) REFERENCES network_nodes(id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Reverse cutover is intentionally conservative and does not delete telemetry.
UPDATE devices
SET organization_id = '00000000-0000-4000-8000-000000000001',
    updated_at = now()
WHERE organization_id = '00000000-0000-4000-8000-000000000002';

UPDATE network_flows
SET organization_id = '00000000-0000-4000-8000-000000000001'
WHERE organization_id = '00000000-0000-4000-8000-000000000002';

UPDATE incidents
SET organization_id = '00000000-0000-4000-8000-000000000001'
WHERE organization_id = '00000000-0000-4000-8000-000000000002';
-- +goose StatementEnd
