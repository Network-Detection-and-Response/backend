-- +goose Up
-- +goose StatementBegin
-- Stage 6: organizations, memberships, devices, credentials, enrollment, tenant columns.
-- Historical telemetry is assigned to a system legacy organization (not shared with new users).

-- Fixed UUID for the system legacy organization (must stay stable across environments).
-- 00000000-0000-4000-8000-000000000001

CREATE TABLE organizations (
    id              UUID PRIMARY KEY,
    name            TEXT NOT NULL,
    slug            TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active', 'suspended', 'deleted', 'system')),
    owner_user_id   UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    is_system       BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT organizations_slug_uidx UNIQUE (slug)
);

CREATE INDEX organizations_owner_user_id_idx ON organizations (owner_user_id);
CREATE INDEX organizations_status_idx ON organizations (status);

CREATE TABLE organization_memberships (
    id               UUID PRIMARY KEY,
    organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role             TEXT NOT NULL
                         CHECK (role IN ('OWNER', 'ADMIN', 'ANALYST', 'VIEWER')),
    status           TEXT NOT NULL DEFAULT 'active'
                         CHECK (status IN ('active', 'invited', 'revoked')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at       TIMESTAMPTZ NULL,
    CONSTRAINT organization_memberships_org_user_uidx UNIQUE (organization_id, user_id)
);

CREATE INDEX organization_memberships_user_id_idx
    ON organization_memberships (user_id)
    WHERE status = 'active';
CREATE INDEX organization_memberships_org_status_idx
    ON organization_memberships (organization_id, status);

CREATE TABLE devices (
    id                   UUID PRIMARY KEY,
    organization_id      UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    created_by_user_id   UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    name                 TEXT NOT NULL,
    sensor_id            TEXT NOT NULL,
    status               TEXT NOT NULL DEFAULT 'pending_enrollment'
                             CHECK (status IN (
                                 'pending_enrollment', 'active', 'offline', 'revoked', 'error'
                             )),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at         TIMESTAMPTZ NULL,
    last_flow_at         TIMESTAMPTZ NULL,
    revoked_at           TIMESTAMPTZ NULL,
    flow_count           BIGINT NOT NULL DEFAULT 0 CHECK (flow_count >= 0),
    metadata             JSONB NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT devices_org_sensor_uidx UNIQUE (organization_id, sensor_id)
);

CREATE INDEX devices_organization_id_idx ON devices (organization_id);
CREATE INDEX devices_status_idx ON devices (status);
CREATE INDEX devices_last_flow_at_idx ON devices (last_flow_at DESC NULLS LAST);

CREATE TABLE device_api_keys (
    id                UUID PRIMARY KEY,
    device_id         UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    organization_id   UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    key_id            TEXT NOT NULL,
    secret_hash       BYTEA NOT NULL,
    status            TEXT NOT NULL DEFAULT 'active'
                          CHECK (status IN ('active', 'revoked', 'rotated')),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at        TIMESTAMPTZ NULL,
    last_used_at      TIMESTAMPTZ NULL,
    created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT device_api_keys_key_id_uidx UNIQUE (key_id)
);

CREATE INDEX device_api_keys_device_id_idx ON device_api_keys (device_id);
CREATE INDEX device_api_keys_active_idx
    ON device_api_keys (key_id)
    WHERE status = 'active';

CREATE TABLE device_enrollment_tokens (
    id                UUID PRIMARY KEY,
    device_id         UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    organization_id   UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    token_hash        BYTEA NOT NULL,
    status            TEXT NOT NULL DEFAULT 'pending'
                          CHECK (status IN ('pending', 'used', 'revoked', 'expired')),
    expires_at        TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    used_at           TIMESTAMPTZ NULL,
    revoked_at        TIMESTAMPTZ NULL,
    created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT device_enrollment_tokens_hash_uidx UNIQUE (token_hash)
);

CREATE INDEX device_enrollment_tokens_device_pending_idx
    ON device_enrollment_tokens (device_id, status)
    WHERE status = 'pending';
CREATE INDEX device_enrollment_tokens_expires_idx
    ON device_enrollment_tokens (expires_at)
    WHERE status = 'pending';

CREATE TABLE security_audit_log (
    id                UUID PRIMARY KEY,
    actor_user_id     UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    organization_id   UUID NULL REFERENCES organizations(id) ON DELETE SET NULL,
    device_id         UUID NULL REFERENCES devices(id) ON DELETE SET NULL,
    action            TEXT NOT NULL,
    metadata          JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX security_audit_log_org_created_idx
    ON security_audit_log (organization_id, created_at DESC);
CREATE INDEX security_audit_log_action_created_idx
    ON security_audit_log (action, created_at DESC);
CREATE INDEX security_audit_log_actor_created_idx
    ON security_audit_log (actor_user_id, created_at DESC);

CREATE TABLE organization_invites (
    id                UUID PRIMARY KEY,
    organization_id   UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email_or_login    TEXT NOT NULL,
    role              TEXT NOT NULL
                          CHECK (role IN ('ADMIN', 'ANALYST', 'VIEWER')),
    token_hash        BYTEA NOT NULL,
    status            TEXT NOT NULL DEFAULT 'pending'
                          CHECK (status IN ('pending', 'accepted', 'revoked', 'expired')),
    expires_at        TIMESTAMPTZ NOT NULL,
    created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    accepted_at       TIMESTAMPTZ NULL,
    revoked_at        TIMESTAMPTZ NULL,
    CONSTRAINT organization_invites_token_hash_uidx UNIQUE (token_hash)
);

CREATE INDEX organization_invites_org_status_idx
    ON organization_invites (organization_id, status);

-- Seed system legacy organization for pre-tenant historical data.
INSERT INTO organizations (
    id, name, slug, status, owner_user_id, is_system, created_at, updated_at
) VALUES (
    '00000000-0000-4000-8000-000000000001',
    'Legacy Unassigned',
    'system-legacy-unassigned',
    'system',
    NULL,
    TRUE,
    now(),
    now()
);

-- Personal organizations for every existing user (idempotent by slug).
INSERT INTO organizations (id, name, slug, status, owner_user_id, is_system, created_at, updated_at)
SELECT
    gen_random_uuid(),
    CASE
        WHEN NULLIF(TRIM(u.name), '') IS NOT NULL THEN TRIM(u.name) || '''s Organization'
        ELSE 'Organization of ' || u.login
    END,
    'user-' || REPLACE(u.id::text, '-', ''),
    'active',
    u.id,
    FALSE,
    now(),
    now()
FROM users u
WHERE NOT EXISTS (
    SELECT 1 FROM organizations o WHERE o.owner_user_id = u.id AND o.is_system = FALSE
);

INSERT INTO organization_memberships (
    id, organization_id, user_id, role, status, created_at, updated_at
)
SELECT
    gen_random_uuid(),
    o.id,
    o.owner_user_id,
    'OWNER',
    'active',
    now(),
    now()
FROM organizations o
WHERE o.owner_user_id IS NOT NULL
  AND o.is_system = FALSE
  AND NOT EXISTS (
      SELECT 1 FROM organization_memberships m
      WHERE m.organization_id = o.id AND m.user_id = o.owner_user_id
  );

-- Tenant columns on telemetry tables.
ALTER TABLE network_flows
    ADD COLUMN organization_id UUID NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    ADD COLUMN device_id UUID NULL REFERENCES devices(id) ON DELETE SET NULL;

ALTER TABLE incidents
    ADD COLUMN organization_id UUID NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    ADD COLUMN device_id UUID NULL REFERENCES devices(id) ON DELETE SET NULL;

ALTER TABLE network_nodes
    ADD COLUMN organization_id UUID NULL REFERENCES organizations(id) ON DELETE RESTRICT;

ALTER TABLE network_edges
    ADD COLUMN organization_id UUID NULL REFERENCES organizations(id) ON DELETE RESTRICT;

ALTER TABLE sensor_commands
    ADD COLUMN organization_id UUID NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    ADD COLUMN device_id UUID NULL REFERENCES devices(id) ON DELETE SET NULL;

ALTER TABLE pcap_artifacts
    ADD COLUMN organization_id UUID NULL REFERENCES organizations(id) ON DELETE RESTRICT;

ALTER TABLE isolation_actions
    ADD COLUMN organization_id UUID NULL REFERENCES organizations(id) ON DELETE RESTRICT;

-- Assign historical rows to legacy org before rewriting topology IDs.
UPDATE network_flows
SET organization_id = '00000000-0000-4000-8000-000000000001'
WHERE organization_id IS NULL;

UPDATE incidents
SET organization_id = '00000000-0000-4000-8000-000000000001'
WHERE organization_id IS NULL;

UPDATE network_nodes
SET organization_id = '00000000-0000-4000-8000-000000000001'
WHERE organization_id IS NULL;

UPDATE network_edges
SET organization_id = '00000000-0000-4000-8000-000000000001'
WHERE organization_id IS NULL;

UPDATE sensor_commands
SET organization_id = '00000000-0000-4000-8000-000000000001'
WHERE organization_id IS NULL;

UPDATE pcap_artifacts
SET organization_id = '00000000-0000-4000-8000-000000000001'
WHERE organization_id IS NULL;

UPDATE isolation_actions
SET organization_id = '00000000-0000-4000-8000-000000000001'
WHERE organization_id IS NULL;

-- Rewrite topology node IDs to org-scoped form: {orgUUID}/{legacyLocalID}.
-- Drop FK temporarily via edge updates after nodes.
ALTER TABLE network_edges DROP CONSTRAINT IF EXISTS network_edges_source_node_id_fkey;
ALTER TABLE network_edges DROP CONSTRAINT IF EXISTS network_edges_target_node_id_fkey;

UPDATE network_edges e
SET source_node_id = e.organization_id::text || '/' || e.source_node_id,
    target_node_id = e.organization_id::text || '/' || e.target_node_id;

UPDATE network_nodes n
SET id = n.organization_id::text || '/' || n.id;

ALTER TABLE network_edges
    ADD CONSTRAINT network_edges_source_node_id_fkey
        FOREIGN KEY (source_node_id) REFERENCES network_nodes(id),
    ADD CONSTRAINT network_edges_target_node_id_fkey
        FOREIGN KEY (target_node_id) REFERENCES network_nodes(id);

-- Replace global MAC uniqueness with per-organization uniqueness.
DROP INDEX IF EXISTS network_nodes_mac_address_uidx;
CREATE UNIQUE INDEX network_nodes_org_mac_uidx
    ON network_nodes (organization_id, mac_address)
    WHERE mac_address IS NOT NULL;

-- Edge uniqueness stays on node pair+protocol (nodes already org-scoped).
-- Add org indexes for tenant filters.
CREATE INDEX network_flows_organization_id_observed_at_idx
    ON network_flows (organization_id, observed_at DESC);
CREATE INDEX network_flows_device_id_observed_at_idx
    ON network_flows (device_id, observed_at DESC);
CREATE INDEX network_flows_org_device_idx
    ON network_flows (organization_id, device_id);

CREATE INDEX incidents_organization_id_created_at_idx
    ON incidents (organization_id, created_at DESC);
CREATE INDEX incidents_org_severity_status_created_idx
    ON incidents (organization_id, severity, status, created_at DESC);
CREATE INDEX incidents_device_id_idx
    ON incidents (device_id);

CREATE INDEX network_nodes_organization_id_last_seen_idx
    ON network_nodes (organization_id, last_seen DESC);
CREATE INDEX network_edges_organization_id_last_seen_idx
    ON network_edges (organization_id, last_seen DESC);

CREATE INDEX sensor_commands_organization_id_idx
    ON sensor_commands (organization_id, created_at DESC);
CREATE INDEX sensor_commands_device_poll_idx
    ON sensor_commands (device_id, status, expires_at)
    WHERE status IN ('pending', 'acked', 'running');

CREATE INDEX pcap_artifacts_organization_id_idx ON pcap_artifacts (organization_id);
CREATE INDEX isolation_actions_organization_id_idx ON isolation_actions (organization_id);

-- Enforce NOT NULL for tenant ownership after backfill.
ALTER TABLE network_flows
    ALTER COLUMN organization_id SET NOT NULL;
ALTER TABLE incidents
    ALTER COLUMN organization_id SET NOT NULL;
ALTER TABLE network_nodes
    ALTER COLUMN organization_id SET NOT NULL;
ALTER TABLE network_edges
    ALTER COLUMN organization_id SET NOT NULL;
ALTER TABLE sensor_commands
    ALTER COLUMN organization_id SET NOT NULL;
ALTER TABLE pcap_artifacts
    ALTER COLUMN organization_id SET NOT NULL;
ALTER TABLE isolation_actions
    ALTER COLUMN organization_id SET NOT NULL;

-- Bootstrap legacy device for historical sensor_id values (no API key yet).
INSERT INTO devices (
    id, organization_id, created_by_user_id, name, sensor_id, status,
    created_at, updated_at, flow_count, metadata
)
SELECT
    gen_random_uuid(),
    '00000000-0000-4000-8000-000000000001',
    NULL,
    'Legacy sensor ' || sensor_id,
    sensor_id,
    'active',
    now(),
    now(),
    COUNT(*)::bigint,
    jsonb_build_object('legacy', true, 'source', 'migration_00010')
FROM network_flows
WHERE sensor_id IS NOT NULL AND TRIM(sensor_id) <> ''
GROUP BY sensor_id
ON CONFLICT (organization_id, sensor_id) DO NOTHING;

-- Ensure core_switch_mirror exists even with zero flows yet.
INSERT INTO devices (
    id, organization_id, created_by_user_id, name, sensor_id, status,
    created_at, updated_at, flow_count, metadata
) VALUES (
    '00000000-0000-4000-8000-000000000010',
    '00000000-0000-4000-8000-000000000001',
    NULL,
    'Production core_switch_mirror',
    'core_switch_mirror',
    'active',
    now(),
    now(),
    0,
    jsonb_build_object('legacy', true, 'production', true, 'source', 'migration_00010')
)
ON CONFLICT (organization_id, sensor_id) DO NOTHING;

UPDATE network_flows f
SET device_id = d.id
FROM devices d
WHERE f.device_id IS NULL
  AND d.organization_id = f.organization_id
  AND d.sensor_id = f.sensor_id;

UPDATE incidents i
SET device_id = f.device_id
FROM network_flows f
WHERE i.flow_id = f.id
  AND i.device_id IS NULL
  AND f.device_id IS NOT NULL;

UPDATE devices d
SET flow_count = COALESCE(stats.cnt, 0),
    last_flow_at = stats.last_flow,
    updated_at = now()
FROM (
    SELECT device_id, COUNT(*)::bigint AS cnt, MAX(observed_at) AS last_flow
    FROM network_flows
    WHERE device_id IS NOT NULL
    GROUP BY device_id
) stats
WHERE d.id = stats.device_id;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Destructive rollback of Stage 6 tenancy. Prefer restore-from-backup in production.

ALTER TABLE isolation_actions DROP COLUMN IF EXISTS organization_id;
ALTER TABLE pcap_artifacts DROP COLUMN IF EXISTS organization_id;
ALTER TABLE sensor_commands DROP COLUMN IF EXISTS device_id;
ALTER TABLE sensor_commands DROP COLUMN IF EXISTS organization_id;

ALTER TABLE network_edges DROP CONSTRAINT IF EXISTS network_edges_source_node_id_fkey;
ALTER TABLE network_edges DROP CONSTRAINT IF EXISTS network_edges_target_node_id_fkey;

UPDATE network_edges
SET source_node_id = regexp_replace(source_node_id, '^[0-9a-fA-F-]{36}/', ''),
    target_node_id = regexp_replace(target_node_id, '^[0-9a-fA-F-]{36}/', '');

UPDATE network_nodes
SET id = regexp_replace(id, '^[0-9a-fA-F-]{36}/', '');

ALTER TABLE network_edges
    ADD CONSTRAINT network_edges_source_node_id_fkey
        FOREIGN KEY (source_node_id) REFERENCES network_nodes(id),
    ADD CONSTRAINT network_edges_target_node_id_fkey
        FOREIGN KEY (target_node_id) REFERENCES network_nodes(id);

DROP INDEX IF EXISTS network_nodes_org_mac_uidx;
CREATE UNIQUE INDEX network_nodes_mac_address_uidx
    ON network_nodes (mac_address)
    WHERE mac_address IS NOT NULL;

ALTER TABLE network_edges DROP COLUMN IF EXISTS organization_id;
ALTER TABLE network_nodes DROP COLUMN IF EXISTS organization_id;
ALTER TABLE incidents DROP COLUMN IF EXISTS device_id;
ALTER TABLE incidents DROP COLUMN IF EXISTS organization_id;
ALTER TABLE network_flows DROP COLUMN IF EXISTS device_id;
ALTER TABLE network_flows DROP COLUMN IF EXISTS organization_id;

DROP TABLE IF EXISTS organization_invites;
DROP TABLE IF EXISTS security_audit_log;
DROP TABLE IF EXISTS device_enrollment_tokens;
DROP TABLE IF EXISTS device_api_keys;
DROP TABLE IF EXISTS devices;
DROP TABLE IF EXISTS organization_memberships;
DROP TABLE IF EXISTS organizations;
-- +goose StatementEnd
