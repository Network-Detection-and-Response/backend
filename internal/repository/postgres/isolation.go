package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ErrIsolationActionNotFound = errors.New("isolation action not found")

// InsertIsolationAction stores a new isolation request row.
func (s *Store) InsertIsolationAction(ctx context.Context, a domain.IsolationAction) error {
	if a.PlannedSteps == nil {
		a.PlannedSteps = json.RawMessage(`[]`)
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO isolation_actions (
			id, command_id, sensor_id, target_ip, action, mode, status, ttl_seconds,
			planned_steps, created_by, created_at, expires_at, related_incident, related_node_id
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,NULLIF($14,'')
		)`,
		a.ID, a.CommandID, a.SensorID, a.TargetIP.String(), a.Action, a.Mode, a.Status,
		a.TTLSeconds, a.PlannedSteps, a.CreatedBy, a.CreatedAt, a.ExpiresAt,
		a.RelatedIncident, a.RelatedNodeID,
	)
	if err != nil {
		return fmt.Errorf("insert isolation_action: %w", err)
	}
	return nil
}

// GetIsolationActionByID loads an isolation action.
func (s *Store) GetIsolationActionByID(ctx context.Context, id uuid.UUID) (domain.IsolationAction, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, command_id, sensor_id, target_ip::text, action, mode, status, ttl_seconds,
		       planned_steps, result, created_by, created_at, expires_at, cancelled_at,
		       related_incident, COALESCE(related_node_id, '')
		FROM isolation_actions WHERE id = $1`, id)
	return scanIsolationAction(row)
}

// GetIsolationActionByCommandID loads isolation linked to a command.
func (s *Store) GetIsolationActionByCommandID(ctx context.Context, commandID uuid.UUID) (domain.IsolationAction, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, command_id, sensor_id, target_ip::text, action, mode, status, ttl_seconds,
		       planned_steps, result, created_by, created_at, expires_at, cancelled_at,
		       related_incident, COALESCE(related_node_id, '')
		FROM isolation_actions WHERE command_id = $1`, commandID)
	a, err := scanIsolationAction(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.IsolationAction{}, ErrIsolationActionNotFound
	}
	return a, err
}

// UpdateIsolationActionStatus updates status/result after command completion or cancel.
func (s *Store) UpdateIsolationActionStatus(
	ctx context.Context,
	id uuid.UUID,
	status string,
	result json.RawMessage,
	cancelledAt *time.Time,
) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE isolation_actions
		SET status = $2, result = COALESCE($3, result), cancelled_at = COALESCE($4, cancelled_at)
		WHERE id = $1`, id, status, result, cancelledAt)
	return err
}

func scanIsolationAction(row scannable) (domain.IsolationAction, error) {
	var a domain.IsolationAction
	var ipText string
	var planned, result []byte
	err := row.Scan(
		&a.ID, &a.CommandID, &a.SensorID, &ipText, &a.Action, &a.Mode, &a.Status, &a.TTLSeconds,
		&planned, &result, &a.CreatedBy, &a.CreatedAt, &a.ExpiresAt, &a.CancelledAt,
		&a.RelatedIncident, &a.RelatedNodeID,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.IsolationAction{}, ErrIsolationActionNotFound
	}
	if err != nil {
		return domain.IsolationAction{}, err
	}
	a.TargetIP = net.ParseIP(ipText)
	if planned == nil {
		planned = []byte(`[]`)
	}
	a.PlannedSteps = planned
	if result != nil {
		a.Result = result
	}
	return a, nil
}
