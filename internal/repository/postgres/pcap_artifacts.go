package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ErrPCAPArtifactNotFound = errors.New("pcap artifact not found")

// InsertPCAPArtifact stores metadata for an uploaded capture.
func (s *Store) InsertPCAPArtifact(ctx context.Context, a domain.PCAPArtifact) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO pcap_artifacts (
			id, command_id, sensor_id, file_name, storage_key, size_bytes,
			sha256_hex, content_type, created_at, expires_at, created_by
		) VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,''),$8,$9,$10,$11)`,
		a.ID, a.CommandID, a.SensorID, a.FileName, a.StorageKey, a.SizeBytes,
		a.SHA256Hex, a.ContentType, a.CreatedAt, a.ExpiresAt, a.CreatedBy,
	)
	if err != nil {
		return fmt.Errorf("insert pcap_artifact: %w", err)
	}
	return nil
}

// GetPCAPArtifactByID loads artifact metadata.
func (s *Store) GetPCAPArtifactByID(ctx context.Context, id uuid.UUID) (domain.PCAPArtifact, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, command_id, sensor_id, file_name, storage_key, size_bytes,
		       COALESCE(sha256_hex, ''), content_type, created_at, expires_at, deleted_at, created_by
		FROM pcap_artifacts WHERE id = $1`, id)
	a, err := scanPCAPArtifact(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.PCAPArtifact{}, ErrPCAPArtifactNotFound
	}
	return a, err
}

// GetPCAPArtifactByCommandID loads the artifact for a command (at most one expected).
func (s *Store) GetPCAPArtifactByCommandID(ctx context.Context, commandID uuid.UUID) (domain.PCAPArtifact, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, command_id, sensor_id, file_name, storage_key, size_bytes,
		       COALESCE(sha256_hex, ''), content_type, created_at, expires_at, deleted_at, created_by
		FROM pcap_artifacts
		WHERE command_id = $1 AND deleted_at IS NULL
		ORDER BY created_at DESC
		LIMIT 1`, commandID)
	a, err := scanPCAPArtifact(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.PCAPArtifact{}, ErrPCAPArtifactNotFound
	}
	return a, err
}

// SoftDeleteExpiredPCAPArtifacts marks expired artifacts deleted and returns their storage keys.
func (s *Store) SoftDeleteExpiredPCAPArtifacts(ctx context.Context, now time.Time, limit int) ([]domain.PCAPArtifact, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		UPDATE pcap_artifacts
		SET deleted_at = $1
		WHERE id IN (
			SELECT id FROM pcap_artifacts
			WHERE deleted_at IS NULL AND expires_at <= $1
			ORDER BY expires_at ASC
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		RETURNING id, command_id, sensor_id, file_name, storage_key, size_bytes,
		          COALESCE(sha256_hex, ''), content_type, created_at, expires_at, deleted_at, created_by`,
		now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.PCAPArtifact, 0)
	for rows.Next() {
		a, err := scanPCAPArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func scanPCAPArtifact(row scannable) (domain.PCAPArtifact, error) {
	var a domain.PCAPArtifact
	err := row.Scan(
		&a.ID, &a.CommandID, &a.SensorID, &a.FileName, &a.StorageKey, &a.SizeBytes,
		&a.SHA256Hex, &a.ContentType, &a.CreatedAt, &a.ExpiresAt, &a.DeletedAt, &a.CreatedBy,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.PCAPArtifact{}, ErrPCAPArtifactNotFound
	}
	return a, err
}
