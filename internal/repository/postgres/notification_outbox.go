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

// ErrOutboxEventDuplicate is returned when (incident_id, event_type) already exists.
var ErrOutboxEventDuplicate = errors.New("notification outbox event already exists")

type queryRower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// InsertIncidentCreatedOutbox writes a pending incident.created outbox row.
// Pass a non-nil tx so the write shares the incident insert transaction.
func (s *Store) InsertIncidentCreatedOutbox(ctx context.Context, tx pgx.Tx, inc domain.Incident) (domain.IncidentNotificationOutbox, error) {
	if tx == nil {
		return domain.IncidentNotificationOutbox{}, fmt.Errorf("insert outbox: transaction required")
	}
	payload, err := json.Marshal(domain.IncidentCreatedOutboxPayload{
		Severity:     inc.Severity,
		Status:       inc.Status,
		AttackClass:  inc.AttackClass,
		MLConfidence: inc.MLConfidence,
	})
	if err != nil {
		return domain.IncidentNotificationOutbox{}, fmt.Errorf("marshal outbox payload: %w", err)
	}
	if len(payload) == 0 {
		payload = []byte(`{}`)
	}

	now := time.Now().UTC()
	const q = `
INSERT INTO incident_notification_outbox (
    id, incident_id, event_type, payload, status, attempts,
    next_attempt_at, created_at, updated_at
) VALUES (
    $1, $2, $3, $4, $5, 0,
    $6, $6, $6
)
RETURNING id, incident_id, event_type, payload, status, attempts,
          next_attempt_at, locked_at, locked_by, processed_at, last_error,
          created_at, updated_at`

	var out domain.IncidentNotificationOutbox
	err = tx.QueryRow(ctx, q,
		uuid.New(), inc.ID, domain.OutboxEventIncidentCreated, payload,
		domain.OutboxStatusPending, now,
	).Scan(
		&out.ID, &out.IncidentID, &out.EventType, &out.Payload, &out.Status, &out.Attempts,
		&out.NextAttemptAt, &out.LockedAt, &out.LockedBy, &out.ProcessedAt, &out.LastError,
		&out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return domain.IncidentNotificationOutbox{}, ErrOutboxEventDuplicate
		}
		return domain.IncidentNotificationOutbox{}, fmt.Errorf("insert outbox: %w", err)
	}
	return out, nil
}

// CountOutboxByIncidentID is a test/ops helper.
func (s *Store) CountOutboxByIncidentID(ctx context.Context, incidentID uuid.UUID) (int64, error) {
	var n int64
	err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM incident_notification_outbox WHERE incident_id = $1`,
		incidentID,
	).Scan(&n)
	return n, err
}

// GetOutboxByIncidentAndType loads one outbox row or pgx.ErrNoRows.
func (s *Store) GetOutboxByIncidentAndType(ctx context.Context, incidentID uuid.UUID, eventType string) (domain.IncidentNotificationOutbox, error) {
	return s.scanOutbox(ctx, s.pool, `
SELECT id, incident_id, event_type, payload, status, attempts,
       next_attempt_at, locked_at, locked_by, processed_at, last_error,
       created_at, updated_at
FROM incident_notification_outbox
WHERE incident_id = $1 AND event_type = $2`, incidentID, eventType)
}

// GetOutboxByID loads one outbox row by primary key or pgx.ErrNoRows.
func (s *Store) GetOutboxByID(ctx context.Context, id uuid.UUID) (domain.IncidentNotificationOutbox, error) {
	return s.scanOutbox(ctx, s.pool, `
SELECT id, incident_id, event_type, payload, status, attempts,
       next_attempt_at, locked_at, locked_by, processed_at, last_error,
       created_at, updated_at
FROM incident_notification_outbox
WHERE id = $1`, id)
}

func (s *Store) scanOutbox(ctx context.Context, q queryRower, sql string, args ...any) (domain.IncidentNotificationOutbox, error) {
	var out domain.IncidentNotificationOutbox
	err := q.QueryRow(ctx, sql, args...).Scan(
		&out.ID, &out.IncidentID, &out.EventType, &out.Payload, &out.Status, &out.Attempts,
		&out.NextAttemptAt, &out.LockedAt, &out.LockedBy, &out.ProcessedAt, &out.LastError,
		&out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		return domain.IncidentNotificationOutbox{}, err
	}
	return out, nil
}
