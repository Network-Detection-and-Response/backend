package ingestion_test

import (
	"context"
	"testing"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

var integrationPortZeroDeviceID = uuid.MustParse("00000000-0000-4000-8000-000000000011")

func ensureIntegrationLegacyBootstrap(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(ctx, `
INSERT INTO organizations (id, name, slug, status, is_system, created_at, updated_at)
VALUES ($1, 'Legacy Unassigned', 'system-legacy-unassigned', 'system', TRUE, now(), now())
ON CONFLICT (id) DO NOTHING`,
		domain.LegacyOrganizationID,
	)
	if err != nil {
		t.Fatalf("bootstrap legacy org: %v", err)
	}
	devices := []struct {
		id       uuid.UUID
		sensorID string
		name     string
	}{
		{domain.LegacyCoreSwitchDeviceID, "core_switch_mirror", "Production core_switch_mirror"},
		{integrationPortZeroDeviceID, "port_zero_probe", "port_zero_probe integration"},
	}
	for _, d := range devices {
		_, err := pool.Exec(ctx, `
INSERT INTO devices (
    id, organization_id, created_by_user_id, name, sensor_id, status, created_at, updated_at, flow_count, metadata
) VALUES ($1, $2, NULL, $3, $4, 'active', now(), now(), 0, '{"legacy":true,"test":true}'::jsonb)
ON CONFLICT (id) DO UPDATE SET
    organization_id = EXCLUDED.organization_id,
    sensor_id = EXCLUDED.sensor_id,
    status = 'active',
    updated_at = now()`,
			d.id, domain.LegacyOrganizationID, d.name, d.sensorID,
		)
		if err != nil {
			t.Fatalf("bootstrap device %s: %v", d.sensorID, err)
		}
	}
}

func legacyDeviceID(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sensorID string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := pool.QueryRow(ctx, `
SELECT id FROM devices WHERE organization_id = $1 AND sensor_id = $2`,
		domain.LegacyOrganizationID, sensorID,
	).Scan(&id)
	if err != nil {
		t.Fatalf("legacy device lookup %q: %v", sensorID, err)
	}
	return id
}