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

// GetUserNotificationSettings returns persisted settings or pgx.ErrNoRows.
func (s *Store) GetUserNotificationSettings(ctx context.Context, userID uuid.UUID) (domain.UserNotificationSettings, error) {
	const q = `
SELECT user_id, telegram_enabled, min_severity, created_at, updated_at
FROM user_notification_settings
WHERE user_id = $1`
	var out domain.UserNotificationSettings
	err := s.pool.QueryRow(ctx, q, userID).Scan(
		&out.UserID, &out.TelegramEnabled, &out.MinSeverity, &out.CreatedAt, &out.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.UserNotificationSettings{}, pgx.ErrNoRows
	}
	if err != nil {
		return domain.UserNotificationSettings{}, fmt.Errorf("get notification settings: %w", err)
	}
	return out, nil
}

// UpsertUserNotificationSettings creates or updates settings for exactly one user.
func (s *Store) UpsertUserNotificationSettings(
	ctx context.Context,
	settings domain.UserNotificationSettings,
) (domain.UserNotificationSettings, error) {
	now := settings.UpdatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	created := settings.CreatedAt
	if created.IsZero() {
		created = now
	}
	const q = `
INSERT INTO user_notification_settings (user_id, telegram_enabled, min_severity, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (user_id) DO UPDATE SET
    telegram_enabled = EXCLUDED.telegram_enabled,
    min_severity = EXCLUDED.min_severity,
    updated_at = EXCLUDED.updated_at
RETURNING user_id, telegram_enabled, min_severity, created_at, updated_at`
	var out domain.UserNotificationSettings
	err := s.pool.QueryRow(ctx, q,
		settings.UserID, settings.TelegramEnabled, settings.MinSeverity, created, now,
	).Scan(&out.UserID, &out.TelegramEnabled, &out.MinSeverity, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return domain.UserNotificationSettings{}, fmt.Errorf("upsert notification settings: %w", err)
	}
	return out, nil
}
