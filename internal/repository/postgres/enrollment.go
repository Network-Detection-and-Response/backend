package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/secrets"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CreateEnrollmentTokenTx inserts a pending enrollment token.
func (s *Store) CreateEnrollmentTokenTx(ctx context.Context, tx pgx.Tx, t domain.DeviceEnrollmentToken) (domain.DeviceEnrollmentToken, error) {
	const q = `
INSERT INTO device_enrollment_tokens (
    id, device_id, organization_id, token_hash, status, expires_at, created_at, used_at, revoked_at, created_by_user_id
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
RETURNING id, device_id, organization_id, token_hash, status, expires_at, created_at, used_at, revoked_at, created_by_user_id`
	row := querier(s, tx).QueryRow(ctx, q,
		t.ID, t.DeviceID, t.OrganizationID, t.TokenHash, t.Status, t.ExpiresAt, t.CreatedAt, t.UsedAt, t.RevokedAt, t.CreatedByUserID,
	)
	return scanEnrollmentToken(row)
}

// CreateDeviceAPIKeyTx inserts a hashed device API key.
func (s *Store) CreateDeviceAPIKeyTx(ctx context.Context, tx pgx.Tx, k domain.DeviceAPIKey) (domain.DeviceAPIKey, error) {
	const q = `
INSERT INTO device_api_keys (
    id, device_id, organization_id, key_id, secret_hash, status, created_at, revoked_at, last_used_at, created_by_user_id
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
RETURNING id, device_id, organization_id, key_id, secret_hash, status, created_at, revoked_at, last_used_at, created_by_user_id`
	row := querier(s, tx).QueryRow(ctx, q,
		k.ID, k.DeviceID, k.OrganizationID, k.KeyID, k.SecretHash, k.Status, k.CreatedAt, k.RevokedAt, k.LastUsedAt, k.CreatedByUserID,
	)
	return scanDeviceAPIKey(row)
}

// RevokeActiveAPIKeysTx marks all active keys for a device as revoked/rotated.
func (s *Store) RevokeActiveAPIKeysTx(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, status string, now time.Time) error {
	_, err := querier(s, tx).Exec(ctx, `
UPDATE device_api_keys
SET status = $2, revoked_at = $3
WHERE device_id = $1 AND status = 'active'`, deviceID, status, now.UTC())
	return err
}

// RevokePendingEnrollmentTokensTx revokes unused pending tokens for a device.
func (s *Store) RevokePendingEnrollmentTokensTx(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, now time.Time) error {
	_, err := querier(s, tx).Exec(ctx, `
UPDATE device_enrollment_tokens
SET status = 'revoked', revoked_at = $2
WHERE device_id = $1 AND status = 'pending'`, deviceID, now.UTC())
	return err
}

// ExchangeEnrollmentTokenResult is returned after a successful one-time exchange.
type ExchangeEnrollmentTokenResult struct {
	Device         domain.Device
	OrganizationID uuid.UUID
	APIKeyID       uuid.UUID
	KeyID          string
	PlaintextKey   string
}

// ExchangeEnrollmentToken atomically consumes a pending token and issues a device API key.
// Uses FOR UPDATE on the token row to prevent double-spend races.
func (s *Store) ExchangeEnrollmentToken(ctx context.Context, rawToken string, expectedSensorID string, now time.Time) (ExchangeEnrollmentTokenResult, error) {
	hash := secrets.HashToken(rawToken)
	var result ExchangeEnrollmentTokenResult

	err := s.WithinTx(ctx, func(tx pgx.Tx) error {
		const lockQ = `
SELECT id, device_id, organization_id, token_hash, status, expires_at, created_at, used_at, revoked_at, created_by_user_id
FROM device_enrollment_tokens
WHERE token_hash = $1
FOR UPDATE`
		tok, err := scanEnrollmentToken(tx.QueryRow(ctx, lockQ, hash))
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrEnrollmentInvalid
			}
			return err
		}
		if !tok.IsExchangeable(now) {
			if tok.Status == domain.EnrollmentPending && !now.Before(tok.ExpiresAt) {
				_, _ = tx.Exec(ctx, `UPDATE device_enrollment_tokens SET status = 'expired' WHERE id = $1 AND status = 'pending'`, tok.ID)
			}
			return ErrEnrollmentInvalid
		}

		dev, err := scanDevice(tx.QueryRow(ctx, `
SELECT id, organization_id, created_by_user_id, name, sensor_id, status,
       created_at, updated_at, last_seen_at, last_flow_at, revoked_at, flow_count, metadata
FROM devices WHERE id = $1 FOR UPDATE`, tok.DeviceID))
		if err != nil {
			return err
		}
		if dev.Status == domain.DeviceRevoked || dev.RevokedAt != nil {
			return ErrEnrollmentInvalid
		}
		if expectedSensorID != "" && expectedSensorID != dev.SensorID {
			return ErrEnrollmentSensorMismatch
		}

		org, err := scanOrganization(tx.QueryRow(ctx, `
SELECT id, name, slug, status, owner_user_id, is_system, created_at, updated_at
FROM organizations WHERE id = $1`, tok.OrganizationID))
		if err != nil {
			return err
		}
		if org.Status != domain.OrgStatusActive && org.Status != domain.OrgStatusSystem {
			return ErrEnrollmentInvalid
		}

		keyID, plaintext, secretHash, err := secrets.NewDeviceAPIKey()
		if err != nil {
			return err
		}
		if err := s.RevokeActiveAPIKeysTx(ctx, tx, dev.ID, domain.DeviceKeyRotated, now); err != nil {
			return err
		}
		apiKey := domain.DeviceAPIKey{
			ID:             uuid.New(),
			DeviceID:       dev.ID,
			OrganizationID: tok.OrganizationID,
			KeyID:          keyID,
			SecretHash:     secretHash,
			Status:         domain.DeviceKeyActive,
			CreatedAt:      now,
		}
		apiKey, err = s.CreateDeviceAPIKeyTx(ctx, tx, apiKey)
		if err != nil {
			return err
		}

		tag, err := tx.Exec(ctx, `
UPDATE device_enrollment_tokens
SET status = 'used', used_at = $2
WHERE id = $1 AND status = 'pending'`, tok.ID, now.UTC())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrEnrollmentInvalid
		}

		_, err = tx.Exec(ctx, `
UPDATE devices SET status = 'active', updated_at = $2 WHERE id = $1 AND status <> 'revoked'`,
			dev.ID, now.UTC())
		if err != nil {
			return err
		}
		dev.Status = domain.DeviceActive

		result = ExchangeEnrollmentTokenResult{
			Device:         dev,
			OrganizationID: tok.OrganizationID,
			APIKeyID:       apiKey.ID,
			KeyID:          keyID,
			PlaintextKey:   plaintext,
		}
		return nil
	})
	return result, err
}

var (
	ErrEnrollmentInvalid        = errors.New("enrollment token invalid")
	ErrEnrollmentSensorMismatch = errors.New("enrollment sensor_id mismatch")
)

// RevokeDeviceFully revokes device, keys, and pending enrollment tokens.
func (s *Store) RevokeDeviceFully(ctx context.Context, deviceID uuid.UUID, now time.Time) error {
	return s.WithinTx(ctx, func(tx pgx.Tx) error {
		if err := s.RevokeActiveAPIKeysTx(ctx, tx, deviceID, domain.DeviceKeyRevoked, now); err != nil {
			return err
		}
		if err := s.RevokePendingEnrollmentTokensTx(ctx, tx, deviceID, now); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
UPDATE devices SET status = 'revoked', revoked_at = $2, updated_at = $2 WHERE id = $1 AND status <> 'revoked'`,
			deviceID, now.UTC())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// RotateDeviceAPIKeyTx revokes active keys and inserts a new one; returns plaintext once.
func (s *Store) RotateDeviceAPIKey(ctx context.Context, deviceID, orgID uuid.UUID, actor *uuid.UUID, now time.Time) (plaintext string, key domain.DeviceAPIKey, err error) {
	err = s.WithinTx(ctx, func(tx pgx.Tx) error {
		dev, err := scanDevice(tx.QueryRow(ctx, `
SELECT id, organization_id, created_by_user_id, name, sensor_id, status,
       created_at, updated_at, last_seen_at, last_flow_at, revoked_at, flow_count, metadata
FROM devices WHERE id = $1 AND organization_id = $2 FOR UPDATE`, deviceID, orgID))
		if err != nil {
			return err
		}
		if dev.Status == domain.DeviceRevoked {
			return fmt.Errorf("device revoked")
		}
		if err := s.RevokeActiveAPIKeysTx(ctx, tx, deviceID, domain.DeviceKeyRotated, now); err != nil {
			return err
		}
		keyID, plain, hash, err := secrets.NewDeviceAPIKey()
		if err != nil {
			return err
		}
		k := domain.DeviceAPIKey{
			ID:              uuid.New(),
			DeviceID:        deviceID,
			OrganizationID:  orgID,
			KeyID:           keyID,
			SecretHash:      hash,
			Status:          domain.DeviceKeyActive,
			CreatedAt:       now,
			CreatedByUserID: actor,
		}
		k, err = s.CreateDeviceAPIKeyTx(ctx, tx, k)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE devices SET status = 'active', updated_at = $2 WHERE id = $1`, deviceID, now.UTC())
		if err != nil {
			return err
		}
		plaintext = plain
		key = k
		return nil
	})
	return plaintext, key, err
}

func scanEnrollmentToken(row rowScanner) (domain.DeviceEnrollmentToken, error) {
	var t domain.DeviceEnrollmentToken
	err := row.Scan(
		&t.ID, &t.DeviceID, &t.OrganizationID, &t.TokenHash, &t.Status, &t.ExpiresAt,
		&t.CreatedAt, &t.UsedAt, &t.RevokedAt, &t.CreatedByUserID,
	)
	return t, err
}

// InsertSecurityAudit writes an audit entry (no secrets in metadata).
func (s *Store) InsertSecurityAudit(ctx context.Context, e domain.SecurityAuditEntry) error {
	return s.InsertSecurityAuditTx(ctx, nil, e)
}

// InsertSecurityAuditTx writes an audit entry inside an optional transaction.
func (s *Store) InsertSecurityAuditTx(ctx context.Context, tx pgx.Tx, e domain.SecurityAuditEntry) error {
	meta := e.Metadata
	if len(meta) == 0 {
		meta = []byte(`{}`)
	}
	_, err := querier(s, tx).Exec(ctx, `
INSERT INTO security_audit_log (id, actor_user_id, organization_id, device_id, action, metadata, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		e.ID, e.ActorUserID, e.OrganizationID, e.DeviceID, e.Action, meta, e.CreatedAt.UTC())
	return err
}
