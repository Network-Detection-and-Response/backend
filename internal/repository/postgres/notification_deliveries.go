package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ListDeliveryRecipientCandidates returns active users with a Telegram link.
// Deprecated for multi-tenant: use ListDeliveryRecipientCandidatesInOrg.
func (s *Store) ListDeliveryRecipientCandidates(ctx context.Context, tx pgx.Tx) ([]domain.DeliveryRecipientCandidate, error) {
	return s.ListDeliveryRecipientCandidatesInOrg(ctx, tx, uuid.Nil)
}

// ListDeliveryRecipientCandidatesInOrg returns linked users who are active members of organizationID.
func (s *Store) ListDeliveryRecipientCandidatesInOrg(ctx context.Context, tx pgx.Tx, organizationID uuid.UUID) ([]domain.DeliveryRecipientCandidate, error) {
	if organizationID == uuid.Nil {
		return nil, fmt.Errorf("organization_id is required")
	}
	const q = `
SELECT u.id,
       l.telegram_chat_id,
       COALESCE(s.telegram_enabled, TRUE) AS telegram_enabled,
       COALESCE(s.min_severity, 'HIGH') AS min_severity
FROM users u
INNER JOIN organization_memberships m
        ON m.user_id = u.id
       AND m.organization_id = $1
       AND m.status = 'active'
INNER JOIN user_telegram_links l ON l.user_id = u.id
LEFT JOIN user_notification_settings s ON s.user_id = u.id
WHERE u.is_active = TRUE
  AND l.telegram_chat_id IS NOT NULL
  AND l.delivery_blocked_at IS NULL`

	var rows pgx.Rows
	var err error
	if tx != nil {
		rows, err = tx.Query(ctx, q, organizationID)
	} else {
		rows, err = s.pool.Query(ctx, q, organizationID)
	}
	if err != nil {
		return nil, fmt.Errorf("list delivery candidates: %w", err)
	}
	defer rows.Close()

	var out []domain.DeliveryRecipientCandidate
	for rows.Next() {
		var c domain.DeliveryRecipientCandidate
		var enabled bool
		var minSev string
		if err := rows.Scan(&c.UserID, &c.ChatID, &enabled, &minSev); err != nil {
			return nil, fmt.Errorf("scan delivery candidate: %w", err)
		}
		c.Settings = domain.UserNotificationSettings{
			UserID:          c.UserID,
			TelegramEnabled: enabled,
			MinSeverity:     minSev,
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// InsertTelegramDeliveriesIgnDuplicates inserts pending deliveries; UNIQUE conflicts are ignored.
func (s *Store) InsertTelegramDeliveriesIgnoreDuplicates(
	ctx context.Context,
	tx pgx.Tx,
	incidentID uuid.UUID,
	recipients []domain.DeliveryRecipientCandidate,
) (int, error) {
	if len(recipients) == 0 {
		return 0, nil
	}
	if tx == nil {
		return 0, fmt.Errorf("insert deliveries: transaction required")
	}
	now := time.Now().UTC()
	created := 0
	const q = `
INSERT INTO telegram_notification_deliveries (
    id, incident_id, user_id, chat_id, status, attempts, next_attempt_at, created_at, updated_at
) VALUES ($1, $2, $3, $4, $5, 0, $6, $6, $6)
ON CONFLICT (incident_id, user_id) DO NOTHING`

	for _, r := range recipients {
		tag, err := tx.Exec(ctx, q,
			uuid.New(), incidentID, r.UserID, r.ChatID,
			domain.DeliveryStatusPending, now,
		)
		if err != nil {
			return created, fmt.Errorf("insert delivery: %w", err)
		}
		created += int(tag.RowsAffected())
	}
	return created, nil
}

// CancelPendingTelegramDeliveriesForUser marks pending/retry deliveries cancelled.
// Sent/dead/sending rows are left unchanged. History is never deleted.
func (s *Store) CancelPendingTelegramDeliveriesForUser(ctx context.Context, userID uuid.UUID) (int64, error) {
	now := time.Now().UTC()
	const q = `
UPDATE telegram_notification_deliveries
SET status = $2,
    locked_at = NULL,
    updated_at = $3,
    last_error = COALESCE(last_error, $4)
WHERE user_id = $1
  AND status = ANY($5::text[])`
	tag, err := s.pool.Exec(ctx, q,
		userID,
		domain.DeliveryStatusCancelled,
		now,
		"cancelled: notifications disabled or telegram unlinked",
		domain.DeliveryCancelableStatuses,
	)
	if err != nil {
		return 0, fmt.Errorf("cancel pending deliveries: %w", err)
	}
	return tag.RowsAffected(), nil
}

// CountTelegramDeliveriesByIncident returns delivery count for tests/ops.
func (s *Store) CountTelegramDeliveriesByIncident(ctx context.Context, incidentID uuid.UUID) (int64, error) {
	var n int64
	err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM telegram_notification_deliveries WHERE incident_id = $1`,
		incidentID,
	).Scan(&n)
	return n, err
}

// ListTelegramDeliveriesByIncident loads all deliveries for an incident.
func (s *Store) ListTelegramDeliveriesByIncident(ctx context.Context, incidentID uuid.UUID) ([]domain.TelegramNotificationDelivery, error) {
	const q = `
SELECT id, incident_id, user_id, chat_id, status, attempts,
       next_attempt_at, locked_at, last_error, telegram_message_id, created_at, updated_at
FROM telegram_notification_deliveries
WHERE incident_id = $1
ORDER BY created_at, user_id`
	rows, err := s.pool.Query(ctx, q, incidentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDeliveries(rows)
}

// ListTelegramDeliveriesByUser loads deliveries for a user.
func (s *Store) ListTelegramDeliveriesByUser(ctx context.Context, userID uuid.UUID) ([]domain.TelegramNotificationDelivery, error) {
	const q = `
SELECT id, incident_id, user_id, chat_id, status, attempts,
       next_attempt_at, locked_at, last_error, telegram_message_id, created_at, updated_at
FROM telegram_notification_deliveries
WHERE user_id = $1
ORDER BY created_at`
	rows, err := s.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDeliveries(rows)
}

// SetTelegramDeliveryStatus updates a delivery status (test/ops helper; used to seed sent rows).
func (s *Store) SetTelegramDeliveryStatus(ctx context.Context, id uuid.UUID, status string) error {
	_, err := s.pool.Exec(ctx, `
UPDATE telegram_notification_deliveries
SET status = $2, updated_at = $3
WHERE id = $1`, id, status, time.Now().UTC())
	return err
}

func scanDeliveries(rows pgx.Rows) ([]domain.TelegramNotificationDelivery, error) {
	var out []domain.TelegramNotificationDelivery
	for rows.Next() {
		var d domain.TelegramNotificationDelivery
		if err := rows.Scan(
			&d.ID, &d.IncidentID, &d.UserID, &d.ChatID, &d.Status, &d.Attempts,
			&d.NextAttemptAt, &d.LockedAt, &d.LastError, &d.TelegramMessageID,
			&d.CreatedAt, &d.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
