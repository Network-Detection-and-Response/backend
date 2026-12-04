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

// DeliverySendContext is the fresh PostgreSQL snapshot required before SendMessage.
type DeliverySendContext struct {
	Delivery domain.TelegramNotificationDelivery
	User     domain.User
	Link     *domain.UserTelegramLink
	Settings domain.UserNotificationSettings
	Incident domain.Incident
}

// RecoverStaleSendingDeliveries returns deliveries stuck in sending after a crash
// back to retry so they can be reclaimed safely.
func (s *Store) RecoverStaleSendingDeliveries(ctx context.Context, staleOlderThan time.Duration) (int64, error) {
	if staleOlderThan <= 0 {
		staleOlderThan = 2 * time.Minute
	}
	now := time.Now().UTC()
	cutoff := now.Add(-staleOlderThan)
	const q = `
UPDATE telegram_notification_deliveries
SET status = $1,
    locked_at = NULL,
    next_attempt_at = $2,
    updated_at = $2,
    last_error = COALESCE(last_error, $3)
WHERE status = $4
  AND locked_at IS NOT NULL
  AND locked_at < $5`
	tag, err := s.pool.Exec(ctx, q,
		domain.DeliveryStatusRetry,
		now,
		"recovered: stale sending lock after backend restart",
		domain.DeliveryStatusSending,
		cutoff,
	)
	if err != nil {
		return 0, fmt.Errorf("recover stale sending: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ClaimNextTelegramDelivery locks one ready pending/retry row with FOR UPDATE SKIP LOCKED,
// marks it sending, commits, and returns it. ok=false when the queue is empty.
func (s *Store) ClaimNextTelegramDelivery(ctx context.Context) (domain.TelegramNotificationDelivery, bool, error) {
	var out domain.TelegramNotificationDelivery
	var claimed bool
	err := s.WithinTx(ctx, func(tx pgx.Tx) error {
		now := time.Now().UTC()
		const q = `
WITH next_row AS (
    SELECT id
    FROM telegram_notification_deliveries
    WHERE status IN ('pending', 'retry')
      AND next_attempt_at <= $1
    ORDER BY next_attempt_at ASC, created_at ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE telegram_notification_deliveries d
SET status = $2,
    locked_at = $1,
    updated_at = $1,
    last_error = NULL
FROM next_row
WHERE d.id = next_row.id
RETURNING d.id, d.incident_id, d.user_id, d.chat_id, d.status, d.attempts,
          d.next_attempt_at, d.locked_at, d.last_error, d.telegram_message_id,
          d.created_at, d.updated_at`
		err := tx.QueryRow(ctx, q, now, domain.DeliveryStatusSending).Scan(
			&out.ID, &out.IncidentID, &out.UserID, &out.ChatID, &out.Status, &out.Attempts,
			&out.NextAttemptAt, &out.LockedAt, &out.LastError, &out.TelegramMessageID,
			&out.CreatedAt, &out.UpdatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			claimed = false
			return nil
		}
		if err != nil {
			return fmt.Errorf("claim delivery: %w", err)
		}
		claimed = true
		return nil
	})
	return out, claimed, err
}

// LoadDeliverySendContext reloads delivery + user + link + settings + incident from PostgreSQL.
func (s *Store) LoadDeliverySendContext(ctx context.Context, deliveryID uuid.UUID) (DeliverySendContext, error) {
	d, err := s.GetTelegramDeliveryByID(ctx, deliveryID)
	if err != nil {
		return DeliverySendContext{}, err
	}
	user, err := s.GetUserByID(ctx, d.UserID)
	if err != nil {
		return DeliverySendContext{}, fmt.Errorf("load delivery user: %w", err)
	}
	inc, err := s.GetIncidentByID(ctx, d.IncidentID)
	if err != nil {
		return DeliverySendContext{}, fmt.Errorf("load delivery incident: %w", err)
	}
	settings, err := s.GetUserNotificationSettings(ctx, d.UserID)
	if errors.Is(err, pgx.ErrNoRows) {
		settings = domain.DefaultUserNotificationSettings(d.UserID)
	} else if err != nil {
		return DeliverySendContext{}, fmt.Errorf("load delivery settings: %w", err)
	}

	link, lerr := s.GetTelegramLinkByUserID(ctx, d.UserID)
	var linkPtr *domain.UserTelegramLink
	switch {
	case errors.Is(lerr, pgx.ErrNoRows):
		linkPtr = nil
	case lerr != nil:
		return DeliverySendContext{}, fmt.Errorf("load delivery link: %w", lerr)
	default:
		linkPtr = &link
	}

	return DeliverySendContext{
		Delivery: d,
		User:     user,
		Link:     linkPtr,
		Settings: settings,
		Incident: inc,
	}, nil
}

// GetTelegramDeliveryByID loads one delivery row.
func (s *Store) GetTelegramDeliveryByID(ctx context.Context, id uuid.UUID) (domain.TelegramNotificationDelivery, error) {
	const q = `
SELECT id, incident_id, user_id, chat_id, status, attempts,
       next_attempt_at, locked_at, last_error, telegram_message_id, created_at, updated_at
FROM telegram_notification_deliveries
WHERE id = $1`
	var d domain.TelegramNotificationDelivery
	err := s.pool.QueryRow(ctx, q, id).Scan(
		&d.ID, &d.IncidentID, &d.UserID, &d.ChatID, &d.Status, &d.Attempts,
		&d.NextAttemptAt, &d.LockedAt, &d.LastError, &d.TelegramMessageID,
		&d.CreatedAt, &d.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.TelegramNotificationDelivery{}, pgx.ErrNoRows
	}
	return d, err
}

// MarkTelegramDeliverySent finalizes a successful send. Only sending rows are updated
// (protects against races with cancel that flipped pending/retry, and against double-send finalize).
func (s *Store) MarkTelegramDeliverySent(ctx context.Context, id uuid.UUID, messageID int64) (bool, error) {
	now := time.Now().UTC()
	tag, err := s.pool.Exec(ctx, `
UPDATE telegram_notification_deliveries
SET status = $2,
    locked_at = NULL,
    telegram_message_id = $3,
    last_error = NULL,
    updated_at = $4
WHERE id = $1 AND status = $5`,
		id, domain.DeliveryStatusSent, messageID, now, domain.DeliveryStatusSending)
	if err != nil {
		return false, fmt.Errorf("mark delivery sent: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// MarkTelegramDeliveryCancelled cancels a claimed (sending) delivery without Telegram call.
func (s *Store) MarkTelegramDeliveryCancelled(ctx context.Context, id uuid.UUID, reason string) (bool, error) {
	now := time.Now().UTC()
	reason = domain.FormatCancelError(reason)
	tag, err := s.pool.Exec(ctx, `
UPDATE telegram_notification_deliveries
SET status = $2,
    locked_at = NULL,
    last_error = $3,
    updated_at = $4
WHERE id = $1 AND status = $5`,
		id, domain.DeliveryStatusCancelled, reason, now, domain.DeliveryStatusSending)
	if err != nil {
		return false, fmt.Errorf("mark delivery cancelled: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// MarkTelegramDeliveryRetry schedules another attempt for a temporary failure.
func (s *Store) MarkTelegramDeliveryRetry(ctx context.Context, id uuid.UUID, attempts int, nextAttemptAt time.Time, lastError string) (bool, error) {
	now := time.Now().UTC()
	lastError = domain.FormatCancelError(lastError)
	tag, err := s.pool.Exec(ctx, `
UPDATE telegram_notification_deliveries
SET status = $2,
    attempts = $3,
    next_attempt_at = $4,
    locked_at = NULL,
    last_error = $5,
    updated_at = $6
WHERE id = $1 AND status = $7`,
		id, domain.DeliveryStatusRetry, attempts, nextAttemptAt, lastError, now, domain.DeliveryStatusSending)
	if err != nil {
		return false, fmt.Errorf("mark delivery retry: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// MarkTelegramDeliveryDead marks a permanent failure or exhausted retries.
func (s *Store) MarkTelegramDeliveryDead(ctx context.Context, id uuid.UUID, attempts int, lastError string) (bool, error) {
	now := time.Now().UTC()
	lastError = domain.FormatCancelError(lastError)
	tag, err := s.pool.Exec(ctx, `
UPDATE telegram_notification_deliveries
SET status = $2,
    attempts = $3,
    locked_at = NULL,
    last_error = $4,
    updated_at = $5
WHERE id = $1 AND status = $6`,
		id, domain.DeliveryStatusDead, attempts, lastError, now, domain.DeliveryStatusSending)
	if err != nil {
		return false, fmt.Errorf("mark delivery dead: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// MarkTelegramLinkUnreachable flags a link after Telegram confirms the chat is unreachable.
// The link row is retained; history is not deleted.
func (s *Store) MarkTelegramLinkUnreachable(ctx context.Context, userID uuid.UUID, reason string) error {
	now := time.Now().UTC()
	reason = domain.FormatCancelError(reason)
	_, err := s.pool.Exec(ctx, `
UPDATE user_telegram_links
SET delivery_blocked_at = COALESCE(delivery_blocked_at, $2),
    unreachable_reason = $3,
    updated_at = $2
WHERE user_id = $1`, userID, now, reason)
	return err
}

// ClearTelegramLinkUnreachable removes the unreachable flag (used after relink/refresh).
func (s *Store) ClearTelegramLinkUnreachable(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	const q = `
UPDATE user_telegram_links
SET delivery_blocked_at = NULL,
    unreachable_reason = NULL,
    updated_at = $2
WHERE user_id = $1`
	now := time.Now().UTC()
	var err error
	if tx != nil {
		_, err = tx.Exec(ctx, q, userID, now)
	} else {
		_, err = s.pool.Exec(ctx, q, userID, now)
	}
	return err
}
