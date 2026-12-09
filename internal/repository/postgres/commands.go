package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

var (
	ErrCommandNotFound      = errors.New("sensor command not found")
	ErrCommandConflict      = errors.New("sensor command conflict")
	ErrCommandIdempotentHit = errors.New("idempotent command already exists")
)

// InsertSensorCommand persists a new pending command and an audit row.
func (s *Store) InsertSensorCommand(ctx context.Context, cmd domain.SensorCommand, audit domain.SensorCommandAudit) error {
	if cmd.Payload == nil {
		cmd.Payload = json.RawMessage(`{}`)
	}
	return s.WithinTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO sensor_commands (
				id, sensor_id, command_type, payload, status, created_by, created_at, expires_at,
				idempotency_key, related_incident, related_node_id
			) VALUES (
				$1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), $10, NULLIF($11, '')
			)`,
			cmd.ID, cmd.SensorID, cmd.CommandType, cmd.Payload, cmd.Status, cmd.CreatedBy,
			cmd.CreatedAt, cmd.ExpiresAt, cmd.IdempotencyKey, cmd.RelatedIncident, cmd.RelatedNodeID,
		)
		if err != nil {
			if isUniqueViolation(err) {
				return ErrCommandIdempotentHit
			}
			return fmt.Errorf("insert sensor_command: %w", err)
		}
		return insertCommandAuditTx(ctx, tx, audit)
	})
}

// GetSensorCommandByID loads a command by id.
func (s *Store) GetSensorCommandByID(ctx context.Context, id uuid.UUID) (domain.SensorCommand, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, sensor_id, command_type, payload, status, created_by, created_at, expires_at,
		       acknowledged_at, started_at, completed_at, result, COALESCE(error, ''),
		       COALESCE(idempotency_key, ''), related_incident, COALESCE(related_node_id, '')
		FROM sensor_commands WHERE id = $1`, id)
	cmd, err := scanSensorCommand(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.SensorCommand{}, ErrCommandNotFound
	}
	return cmd, err
}

// GetSensorCommandByIdempotency returns an existing command for (sensor_id, key).
func (s *Store) GetSensorCommandByIdempotency(ctx context.Context, sensorID, key string) (domain.SensorCommand, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, sensor_id, command_type, payload, status, created_by, created_at, expires_at,
		       acknowledged_at, started_at, completed_at, result, COALESCE(error, ''),
		       COALESCE(idempotency_key, ''), related_incident, COALESCE(related_node_id, '')
		FROM sensor_commands
		WHERE sensor_id = $1 AND idempotency_key = $2`, sensorID, key)
	cmd, err := scanSensorCommand(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.SensorCommand{}, ErrCommandNotFound
	}
	return cmd, err
}

// ListPendingCommandsForSensor returns non-expired pending commands for polling.
func (s *Store) ListPendingCommandsForSensor(ctx context.Context, sensorID string, limit int, now time.Time) ([]domain.SensorCommand, error) {
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, sensor_id, command_type, payload, status, created_by, created_at, expires_at,
		       acknowledged_at, started_at, completed_at, result, COALESCE(error, ''),
		       COALESCE(idempotency_key, ''), related_incident, COALESCE(related_node_id, '')
		FROM sensor_commands
		WHERE sensor_id = $1
		  AND status = 'pending'
		  AND expires_at > $2
		ORDER BY created_at ASC
		LIMIT $3`, sensorID, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]domain.SensorCommand, 0)
	for rows.Next() {
		cmd, err := scanSensorCommand(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, cmd)
	}
	return out, rows.Err()
}

// ListInFlightCommandsForSensor returns acked/running non-expired commands (resume after crash).
func (s *Store) ListInFlightCommandsForSensor(ctx context.Context, sensorID string, limit int, now time.Time) ([]domain.SensorCommand, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, sensor_id, command_type, payload, status, created_by, created_at, expires_at,
		       acknowledged_at, started_at, completed_at, result, COALESCE(error, ''),
		       COALESCE(idempotency_key, ''), related_incident, COALESCE(related_node_id, '')
		FROM sensor_commands
		WHERE sensor_id = $1
		  AND status IN ('acked', 'running')
		  AND expires_at > $2
		ORDER BY created_at ASC
		LIMIT $3`, sensorID, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]domain.SensorCommand, 0)
	for rows.Next() {
		cmd, err := scanSensorCommand(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, cmd)
	}
	return out, rows.Err()
}

// AckSensorCommand transitions pending → acked (idempotent for acked/running).
func (s *Store) AckSensorCommand(ctx context.Context, id uuid.UUID, sensorID string, now time.Time, audit domain.SensorCommandAudit) (domain.SensorCommand, error) {
	var out domain.SensorCommand
	err := s.WithinTx(ctx, func(tx pgx.Tx) error {
		cmd, err := getSensorCommandTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if cmd.SensorID != sensorID {
			return ErrCommandNotFound
		}
		if cmd.IsExpiredAt(now) && !domain.IsTerminalCommandStatus(cmd.Status) {
			if err := expireCommandTx(ctx, tx, &cmd, now); err != nil {
				return err
			}
			out = cmd
			return ErrCommandConflict
		}
		if err := domain.CanAckCommand(cmd.Status); err != nil {
			return fmt.Errorf("%w: %v", ErrCommandConflict, err)
		}
		if cmd.Status == domain.CommandStatusPending {
			cmd.Status = domain.CommandStatusAcked
			t := now
			cmd.AcknowledgedAt = &t
			_, err = tx.Exec(ctx, `
				UPDATE sensor_commands
				SET status = 'acked', acknowledged_at = $2
				WHERE id = $1 AND status = 'pending'`, id, now)
			if err != nil {
				return err
			}
		}
		if err := insertCommandAuditTx(ctx, tx, audit); err != nil {
			return err
		}
		out = cmd
		return nil
	})
	return out, err
}

// MarkSensorCommandRunning sets status=running.
func (s *Store) MarkSensorCommandRunning(ctx context.Context, id uuid.UUID, sensorID string, now time.Time, audit domain.SensorCommandAudit) (domain.SensorCommand, error) {
	var out domain.SensorCommand
	err := s.WithinTx(ctx, func(tx pgx.Tx) error {
		cmd, err := getSensorCommandTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if cmd.SensorID != sensorID {
			return ErrCommandNotFound
		}
		if cmd.IsExpiredAt(now) && !domain.IsTerminalCommandStatus(cmd.Status) {
			if err := expireCommandTx(ctx, tx, &cmd, now); err != nil {
				return err
			}
			out = cmd
			return ErrCommandConflict
		}
		if err := domain.CanMarkRunning(cmd.Status); err != nil {
			return fmt.Errorf("%w: %v", ErrCommandConflict, err)
		}
		if cmd.Status != domain.CommandStatusRunning {
			cmd.Status = domain.CommandStatusRunning
			t := now
			cmd.StartedAt = &t
			_, err = tx.Exec(ctx, `
				UPDATE sensor_commands
				SET status = 'running', started_at = COALESCE(started_at, $2)
				WHERE id = $1 AND status IN ('acked', 'running')`, id, now)
			if err != nil {
				return err
			}
		}
		if err := insertCommandAuditTx(ctx, tx, audit); err != nil {
			return err
		}
		out = cmd
		return nil
	})
	return out, err
}

// CompleteSensorCommand sets succeeded/failed with result (idempotent if already same terminal).
func (s *Store) CompleteSensorCommand(
	ctx context.Context,
	id uuid.UUID,
	sensorID string,
	success bool,
	result json.RawMessage,
	errMsg string,
	now time.Time,
	audit domain.SensorCommandAudit,
) (domain.SensorCommand, error) {
	var out domain.SensorCommand
	err := s.WithinTx(ctx, func(tx pgx.Tx) error {
		cmd, err := getSensorCommandTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if cmd.SensorID != sensorID {
			return ErrCommandNotFound
		}
		target := domain.CommandStatusSucceeded
		if !success {
			target = domain.CommandStatusFailed
		}
		if domain.IsTerminalCommandStatus(cmd.Status) {
			if cmd.Status == target {
				out = cmd
				return nil // idempotent
			}
			return fmt.Errorf("%w: already %s", ErrCommandConflict, cmd.Status)
		}
		if err := domain.CanCompleteCommand(cmd.Status); err != nil {
			return fmt.Errorf("%w: %v", ErrCommandConflict, err)
		}
		if result == nil {
			result = json.RawMessage(`{}`)
		}
		cmd.Status = target
		cmd.Result = result
		cmd.Error = errMsg
		t := now
		cmd.CompletedAt = &t
		_, err = tx.Exec(ctx, `
			UPDATE sensor_commands
			SET status = $2, result = $3, error = NULLIF($4, ''), completed_at = $5
			WHERE id = $1 AND status IN ('acked', 'running')`,
			id, target, result, errMsg, now)
		if err != nil {
			return err
		}
		if err := insertCommandAuditTx(ctx, tx, audit); err != nil {
			return err
		}
		out = cmd
		return nil
	})
	return out, err
}

// CancelSensorCommand cancels pending/acked commands.
func (s *Store) CancelSensorCommand(ctx context.Context, id uuid.UUID, now time.Time, audit domain.SensorCommandAudit) (domain.SensorCommand, error) {
	var out domain.SensorCommand
	err := s.WithinTx(ctx, func(tx pgx.Tx) error {
		cmd, err := getSensorCommandTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := domain.CanCancelCommand(cmd.Status); err != nil {
			return fmt.Errorf("%w: %v", ErrCommandConflict, err)
		}
		if cmd.Status != domain.CommandStatusCancelled {
			cmd.Status = domain.CommandStatusCancelled
			t := now
			cmd.CompletedAt = &t
			_, err = tx.Exec(ctx, `
				UPDATE sensor_commands
				SET status = 'cancelled', completed_at = $2
				WHERE id = $1 AND status IN ('pending', 'acked')`, id, now)
			if err != nil {
				return err
			}
		}
		if err := insertCommandAuditTx(ctx, tx, audit); err != nil {
			return err
		}
		out = cmd
		return nil
	})
	return out, err
}

// ExpireDueCommands marks pending/acked/running past expires_at as expired.
func (s *Store) ExpireDueCommands(ctx context.Context, now time.Time, limit int) (int, error) {
	if limit <= 0 {
		limit = 100
	}
	tag, err := s.pool.Exec(ctx, `
		WITH due AS (
			SELECT id FROM sensor_commands
			WHERE status IN ('pending', 'acked', 'running')
			  AND expires_at <= $1
			ORDER BY expires_at ASC
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		UPDATE sensor_commands sc
		SET status = 'expired', completed_at = $1, error = COALESCE(NULLIF(error, ''), 'command expired')
		FROM due WHERE sc.id = due.id`, now, limit)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func getSensorCommandTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (domain.SensorCommand, error) {
	row := tx.QueryRow(ctx, `
		SELECT id, sensor_id, command_type, payload, status, created_by, created_at, expires_at,
		       acknowledged_at, started_at, completed_at, result, COALESCE(error, ''),
		       COALESCE(idempotency_key, ''), related_incident, COALESCE(related_node_id, '')
		FROM sensor_commands WHERE id = $1 FOR UPDATE`, id)
	cmd, err := scanSensorCommand(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.SensorCommand{}, ErrCommandNotFound
	}
	return cmd, err
}

func expireCommandTx(ctx context.Context, tx pgx.Tx, cmd *domain.SensorCommand, now time.Time) error {
	cmd.Status = domain.CommandStatusExpired
	t := now
	cmd.CompletedAt = &t
	if cmd.Error == "" {
		cmd.Error = "command expired"
	}
	_, err := tx.Exec(ctx, `
		UPDATE sensor_commands
		SET status = 'expired', completed_at = $2, error = COALESCE(NULLIF(error, ''), 'command expired')
		WHERE id = $1`, cmd.ID, now)
	return err
}

func insertCommandAuditTx(ctx context.Context, tx pgx.Tx, audit domain.SensorCommandAudit) error {
	if audit.ID == uuid.Nil {
		audit.ID = uuid.New()
	}
	if audit.Details == nil {
		audit.Details = json.RawMessage(`{}`)
	}
	if audit.CreatedAt.IsZero() {
		audit.CreatedAt = time.Now().UTC()
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO sensor_command_audit (id, command_id, event_type, actor, details, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		audit.ID, audit.CommandID, audit.EventType, audit.Actor, audit.Details, audit.CreatedAt,
	)
	return err
}

type scannable interface {
	Scan(dest ...any) error
}

func scanSensorCommand(row scannable) (domain.SensorCommand, error) {
	var cmd domain.SensorCommand
	var payload, result []byte
	err := row.Scan(
		&cmd.ID, &cmd.SensorID, &cmd.CommandType, &payload, &cmd.Status, &cmd.CreatedBy,
		&cmd.CreatedAt, &cmd.ExpiresAt, &cmd.AcknowledgedAt, &cmd.StartedAt, &cmd.CompletedAt,
		&result, &cmd.Error, &cmd.IdempotencyKey, &cmd.RelatedIncident, &cmd.RelatedNodeID,
	)
	if err != nil {
		return domain.SensorCommand{}, err
	}
	if payload == nil {
		payload = []byte(`{}`)
	}
	cmd.Payload = payload
	if result != nil {
		cmd.Result = result
	}
	return cmd, nil
}
