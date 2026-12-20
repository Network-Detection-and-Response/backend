package postgres

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CreateDevice inserts a device row.
func (s *Store) CreateDevice(ctx context.Context, d domain.Device) (domain.Device, error) {
	return s.CreateDeviceTx(ctx, nil, d)
}

// CreateDeviceTx inserts a device inside an optional transaction.
func (s *Store) CreateDeviceTx(ctx context.Context, tx pgx.Tx, d domain.Device) (domain.Device, error) {
	meta := d.Metadata
	if len(meta) == 0 {
		meta = json.RawMessage(`{}`)
	}
	const q = `
INSERT INTO devices (
    id, organization_id, created_by_user_id, name, sensor_id, status,
    created_at, updated_at, last_seen_at, last_flow_at, revoked_at, flow_count, metadata
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
RETURNING id, organization_id, created_by_user_id, name, sensor_id, status,
          created_at, updated_at, last_seen_at, last_flow_at, revoked_at, flow_count, metadata`
	row := querier(s, tx).QueryRow(ctx, q,
		d.ID, d.OrganizationID, d.CreatedByUserID, d.Name, d.SensorID, d.Status,
		d.CreatedAt, d.UpdatedAt, d.LastSeenAt, d.LastFlowAt, d.RevokedAt, d.FlowCount, meta,
	)
	return scanDevice(row)
}

// GetDeviceByID loads a device by id.
func (s *Store) GetDeviceByID(ctx context.Context, id uuid.UUID) (domain.Device, error) {
	const q = `
SELECT id, organization_id, created_by_user_id, name, sensor_id, status,
       created_at, updated_at, last_seen_at, last_flow_at, revoked_at, flow_count, metadata
FROM devices WHERE id = $1`
	return scanDevice(s.pool.QueryRow(ctx, q, id))
}

// GetDeviceByOrgAndID loads a device scoped to an organization.
func (s *Store) GetDeviceByOrgAndID(ctx context.Context, orgID, deviceID uuid.UUID) (domain.Device, error) {
	const q = `
SELECT id, organization_id, created_by_user_id, name, sensor_id, status,
       created_at, updated_at, last_seen_at, last_flow_at, revoked_at, flow_count, metadata
FROM devices WHERE id = $1 AND organization_id = $2`
	return scanDevice(s.pool.QueryRow(ctx, q, deviceID, orgID))
}

// GetDeviceByOrgAndSensorID loads a device by sensor_id within an org.
func (s *Store) GetDeviceByOrgAndSensorID(ctx context.Context, orgID uuid.UUID, sensorID string) (domain.Device, error) {
	const q = `
SELECT id, organization_id, created_by_user_id, name, sensor_id, status,
       created_at, updated_at, last_seen_at, last_flow_at, revoked_at, flow_count, metadata
FROM devices WHERE organization_id = $1 AND sensor_id = $2`
	return scanDevice(s.pool.QueryRow(ctx, q, orgID, sensorID))
}

// ListDevicesByOrganization returns devices for an org ordered by created_at DESC.
func (s *Store) ListDevicesByOrganization(ctx context.Context, orgID uuid.UUID) ([]domain.Device, error) {
	const q = `
SELECT id, organization_id, created_by_user_id, name, sensor_id, status,
       created_at, updated_at, last_seen_at, last_flow_at, revoked_at, flow_count, metadata
FROM devices
WHERE organization_id = $1
ORDER BY created_at DESC`
	rows, err := s.pool.Query(ctx, q, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// UpdateDeviceStatus sets status and optional revoked_at.
func (s *Store) UpdateDeviceStatus(ctx context.Context, deviceID uuid.UUID, status string, revokedAt *time.Time, now time.Time) error {
	tag, err := s.pool.Exec(ctx, `
UPDATE devices SET status = $2, revoked_at = $3, updated_at = $4 WHERE id = $1`,
		deviceID, status, revokedAt, now.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return nil
}

// TouchDeviceActivity updates last_seen / last_flow / flow_count after ingest.
func (s *Store) TouchDeviceActivity(ctx context.Context, deviceID uuid.UUID, observedAt time.Time, flowCount int, now time.Time) error {
	_, err := s.pool.Exec(ctx, `
UPDATE devices
SET last_seen_at = GREATEST(COALESCE(last_seen_at, to_timestamp(0)), $2),
    last_flow_at = GREATEST(COALESCE(last_flow_at, to_timestamp(0)), $2),
    flow_count = flow_count + $3,
    status = CASE WHEN status = 'pending_enrollment' THEN 'active'
                  WHEN status = 'offline' THEN 'active'
                  ELSE status END,
    updated_at = $4
WHERE id = $1 AND status <> 'revoked'`,
		deviceID, observedAt.UTC(), flowCount, now.UTC())
	return err
}

// HasActiveAPIKey reports whether the device currently has an active key.
func (s *Store) HasActiveAPIKey(ctx context.Context, deviceID uuid.UUID) (bool, error) {
	var n int64
	err := s.pool.QueryRow(ctx, `
SELECT COUNT(*) FROM device_api_keys WHERE device_id = $1 AND status = 'active'`, deviceID).Scan(&n)
	return n > 0, err
}

// GetActiveAPIKeyMeta returns metadata for the active key (no secret).
func (s *Store) GetActiveAPIKeyMeta(ctx context.Context, deviceID uuid.UUID) (domain.DeviceAPIKey, error) {
	const q = `
SELECT id, device_id, organization_id, key_id, secret_hash, status, created_at, revoked_at, last_used_at, created_by_user_id
FROM device_api_keys
WHERE device_id = $1 AND status = 'active'
ORDER BY created_at DESC
LIMIT 1`
	return scanDeviceAPIKey(s.pool.QueryRow(ctx, q))
}

func scanDevice(row rowScanner) (domain.Device, error) {
	var d domain.Device
	var meta []byte
	err := row.Scan(
		&d.ID, &d.OrganizationID, &d.CreatedByUserID, &d.Name, &d.SensorID, &d.Status,
		&d.CreatedAt, &d.UpdatedAt, &d.LastSeenAt, &d.LastFlowAt, &d.RevokedAt, &d.FlowCount, &meta,
	)
	if err != nil {
		return domain.Device{}, err
	}
	if len(meta) == 0 {
		d.Metadata = json.RawMessage(`{}`)
	} else {
		d.Metadata = json.RawMessage(meta)
	}
	return d, nil
}

func scanDeviceAPIKey(row rowScanner) (domain.DeviceAPIKey, error) {
	var k domain.DeviceAPIKey
	err := row.Scan(
		&k.ID, &k.DeviceID, &k.OrganizationID, &k.KeyID, &k.SecretHash, &k.Status,
		&k.CreatedAt, &k.RevokedAt, &k.LastUsedAt, &k.CreatedByUserID,
	)
	return k, err
}

// ResolveDeviceByAPIKeyID loads active key + device + organization for sensor auth.
func (s *Store) ResolveDeviceByAPIKeyID(ctx context.Context, keyID string) (domain.DeviceAPIKey, domain.Device, domain.Organization, error) {
	const q = `
SELECT k.id, k.device_id, k.organization_id, k.key_id, k.secret_hash, k.status, k.created_at, k.revoked_at, k.last_used_at, k.created_by_user_id,
       d.id, d.organization_id, d.created_by_user_id, d.name, d.sensor_id, d.status,
       d.created_at, d.updated_at, d.last_seen_at, d.last_flow_at, d.revoked_at, d.flow_count, d.metadata,
       o.id, o.name, o.slug, o.status, o.owner_user_id, o.is_system, o.created_at, o.updated_at
FROM device_api_keys k
INNER JOIN devices d ON d.id = k.device_id
INNER JOIN organizations o ON o.id = k.organization_id
WHERE k.key_id = $1`
	row := s.pool.QueryRow(ctx, q, keyID)
	var k domain.DeviceAPIKey
	var d domain.Device
	var o domain.Organization
	var meta []byte
	err := row.Scan(
		&k.ID, &k.DeviceID, &k.OrganizationID, &k.KeyID, &k.SecretHash, &k.Status, &k.CreatedAt, &k.RevokedAt, &k.LastUsedAt, &k.CreatedByUserID,
		&d.ID, &d.OrganizationID, &d.CreatedByUserID, &d.Name, &d.SensorID, &d.Status,
		&d.CreatedAt, &d.UpdatedAt, &d.LastSeenAt, &d.LastFlowAt, &d.RevokedAt, &d.FlowCount, &meta,
		&o.ID, &o.Name, &o.Slug, &o.Status, &o.OwnerUserID, &o.IsSystem, &o.CreatedAt, &o.UpdatedAt,
	)
	if err != nil {
		return domain.DeviceAPIKey{}, domain.Device{}, domain.Organization{}, err
	}
	if len(meta) == 0 {
		d.Metadata = json.RawMessage(`{}`)
	} else {
		d.Metadata = json.RawMessage(meta)
	}
	return k, d, o, nil
}

// TouchAPIKeyLastUsed updates last_used_at best-effort.
func (s *Store) TouchAPIKeyLastUsed(ctx context.Context, keyRowID uuid.UUID, now time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE device_api_keys SET last_used_at = $2 WHERE id = $1`, keyRowID, now.UTC())
	return err
}

// GetLegacyDeviceForSensor resolves the bootstrap Sensor used by the shared legacy API key.
// After tenant cutover the production device may live in the production organization.
func (s *Store) GetLegacyDeviceForSensor(ctx context.Context, sensorID string) (domain.Device, domain.Organization, error) {
	orgs := []uuid.UUID{domain.ProductionOrganizationID, domain.LegacyOrganizationID}
	for _, orgID := range orgs {
		d, err := s.GetDeviceByOrgAndSensorID(ctx, orgID, sensorID)
		if err == nil {
			o, oerr := s.GetOrganizationByID(ctx, d.OrganizationID)
			return d, o, oerr
		}
		if err != pgx.ErrNoRows {
			return domain.Device{}, domain.Organization{}, err
		}
	}
	d, err := s.GetDeviceByID(ctx, domain.LegacyCoreSwitchDeviceID)
	if err != nil {
		return domain.Device{}, domain.Organization{}, err
	}
	o, err := s.GetOrganizationByID(ctx, d.OrganizationID)
	return d, o, err
}
