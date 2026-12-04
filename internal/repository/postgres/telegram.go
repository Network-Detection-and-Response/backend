package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	// ErrTelegramUserTaken is returned when telegram_user_id is already linked to another NDR user.
	ErrTelegramUserTaken = errors.New("telegram user already linked")
	// ErrUserAlreadyLinked is returned when the NDR user already has a Telegram binding.
	ErrUserAlreadyLinked = errors.New("user already has a telegram link")
)

// InvalidateUnusedTelegramLinkTokens marks all unused tokens for a user as used (invalid).
func (s *Store) InvalidateUnusedTelegramLinkTokens(ctx context.Context, userID uuid.UUID, usedAt time.Time) error {
	const q = `
UPDATE telegram_link_tokens
SET used_at = $2
WHERE user_id = $1 AND used_at IS NULL`
	_, err := s.pool.Exec(ctx, q, userID, usedAt)
	return err
}

// CreateTelegramLinkToken inserts a new hashed one-time token.
func (s *Store) CreateTelegramLinkToken(ctx context.Context, token domain.TelegramLinkToken) (domain.TelegramLinkToken, error) {
	const q = `
INSERT INTO telegram_link_tokens (id, user_id, token_hash, expires_at, used_at, created_at)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, user_id, token_hash, expires_at, used_at, created_at`
	var out domain.TelegramLinkToken
	err := s.pool.QueryRow(ctx, q,
		token.ID, token.UserID, token.TokenHash, token.ExpiresAt, token.UsedAt, token.CreatedAt,
	).Scan(&out.ID, &out.UserID, &out.TokenHash, &out.ExpiresAt, &out.UsedAt, &out.CreatedAt)
	return out, err
}

// GetTelegramLinkByUserID returns the active link for a user, or pgx.ErrNoRows.
func (s *Store) GetTelegramLinkByUserID(ctx context.Context, userID uuid.UUID) (domain.UserTelegramLink, error) {
	const q = `
SELECT id, user_id, telegram_user_id, telegram_chat_id, linked_at, created_at, updated_at,
       delivery_blocked_at, unreachable_reason
FROM user_telegram_links
WHERE user_id = $1`
	var out domain.UserTelegramLink
	err := s.pool.QueryRow(ctx, q, userID).Scan(
		&out.ID, &out.UserID, &out.TelegramUserID, &out.TelegramChatID,
		&out.LinkedAt, &out.CreatedAt, &out.UpdatedAt,
		&out.DeliveryBlockedAt, &out.UnreachableReason,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.UserTelegramLink{}, pgx.ErrNoRows
	}
	return out, err
}

// DeleteTelegramLinkByUserID removes the link for the given user. RowsAffected may be 0.
func (s *Store) DeleteTelegramLinkByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	const q = `DELETE FROM user_telegram_links WHERE user_id = $1`
	tag, err := s.pool.Exec(ctx, q, userID)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// GetTelegramLinkByTelegramUserID returns the link for a Telegram user ID, or pgx.ErrNoRows.
func (s *Store) GetTelegramLinkByTelegramUserID(ctx context.Context, telegramUserID int64) (domain.UserTelegramLink, error) {
	const q = `
SELECT id, user_id, telegram_user_id, telegram_chat_id, linked_at, created_at, updated_at,
       delivery_blocked_at, unreachable_reason
FROM user_telegram_links
WHERE telegram_user_id = $1`
	var out domain.UserTelegramLink
	err := s.pool.QueryRow(ctx, q, telegramUserID).Scan(
		&out.ID, &out.UserID, &out.TelegramUserID, &out.TelegramChatID,
		&out.LinkedAt, &out.CreatedAt, &out.UpdatedAt,
		&out.DeliveryBlockedAt, &out.UnreachableReason,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.UserTelegramLink{}, pgx.ErrNoRows
	}
	return out, err
}

// DeleteTelegramLinkByTelegramUserID removes only the row for this Telegram user. RowsAffected may be 0.
func (s *Store) DeleteTelegramLinkByTelegramUserID(ctx context.Context, telegramUserID int64) (int64, error) {
	const q = `DELETE FROM user_telegram_links WHERE telegram_user_id = $1`
	tag, err := s.pool.Exec(ctx, q, telegramUserID)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// GetTelegramLinkTokenByHashForUpdate locks the token row inside a transaction.
func getTelegramLinkTokenByHashForUpdate(ctx context.Context, tx pgx.Tx, tokenHash []byte) (domain.TelegramLinkToken, error) {
	const q = `
SELECT id, user_id, token_hash, expires_at, used_at, created_at
FROM telegram_link_tokens
WHERE token_hash = $1
FOR UPDATE`
	var out domain.TelegramLinkToken
	err := tx.QueryRow(ctx, q, tokenHash).Scan(
		&out.ID, &out.UserID, &out.TokenHash, &out.ExpiresAt, &out.UsedAt, &out.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.TelegramLinkToken{}, pgx.ErrNoRows
	}
	return out, err
}

// ConsumeTelegramLinkTokenTx atomically validates a token and creates a user↔Telegram link.
// It must run inside a transaction started by the caller (WithinTx).
func ConsumeTelegramLinkTokenTx(
	ctx context.Context,
	tx pgx.Tx,
	tokenHash []byte,
	telegramUserID, telegramChatID int64,
	now time.Time,
) (domain.UserTelegramLink, error) {
	tok, err := getTelegramLinkTokenByHashForUpdate(ctx, tx, tokenHash)
	if err != nil {
		return domain.UserTelegramLink{}, err
	}
	if tok.UsedAt != nil {
		return domain.UserTelegramLink{}, ErrTokenAlreadyUsed
	}
	if !now.Before(tok.ExpiresAt) {
		return domain.UserTelegramLink{}, ErrTokenExpired
	}

	var existing domain.UserTelegramLink
	err = tx.QueryRow(ctx, `
SELECT id, user_id, telegram_user_id, telegram_chat_id, linked_at, created_at, updated_at,
       delivery_blocked_at, unreachable_reason
FROM user_telegram_links
WHERE user_id = $1
FOR UPDATE`, tok.UserID).Scan(
		&existing.ID, &existing.UserID, &existing.TelegramUserID, &existing.TelegramChatID,
		&existing.LinkedAt, &existing.CreatedAt, &existing.UpdatedAt,
		&existing.DeliveryBlockedAt, &existing.UnreachableReason,
	)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// proceed to insert
	case err != nil:
		return domain.UserTelegramLink{}, err
	default:
		if existing.TelegramUserID != telegramUserID {
			return domain.UserTelegramLink{}, ErrUserAlreadyLinked
		}
		// Same Telegram account: refresh chat id, clear unreachable, mark token used.
		const upd = `
UPDATE user_telegram_links
SET telegram_chat_id = $2,
    updated_at = $3,
    delivery_blocked_at = NULL,
    unreachable_reason = NULL
WHERE user_id = $1
RETURNING id, user_id, telegram_user_id, telegram_chat_id, linked_at, created_at, updated_at,
          delivery_blocked_at, unreachable_reason`
		var out domain.UserTelegramLink
		if err := tx.QueryRow(ctx, upd, tok.UserID, telegramChatID, now).Scan(
			&out.ID, &out.UserID, &out.TelegramUserID, &out.TelegramChatID,
			&out.LinkedAt, &out.CreatedAt, &out.UpdatedAt,
			&out.DeliveryBlockedAt, &out.UnreachableReason,
		); err != nil {
			return domain.UserTelegramLink{}, err
		}
		if _, err := tx.Exec(ctx, `
UPDATE telegram_link_tokens SET used_at = $2 WHERE id = $1 AND used_at IS NULL`, tok.ID, now); err != nil {
			return domain.UserTelegramLink{}, err
		}
		return out, nil
	}

	var otherUser uuid.UUID
	err = tx.QueryRow(ctx, `
SELECT user_id FROM user_telegram_links WHERE telegram_user_id = $1 FOR UPDATE`, telegramUserID).Scan(&otherUser)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// free
	case err != nil:
		return domain.UserTelegramLink{}, err
	default:
		if otherUser != tok.UserID {
			return domain.UserTelegramLink{}, ErrTelegramUserTaken
		}
	}

	link := domain.UserTelegramLink{
		ID:             uuid.New(),
		UserID:         tok.UserID,
		TelegramUserID: telegramUserID,
		TelegramChatID: telegramChatID,
		LinkedAt:       now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	const ins = `
INSERT INTO user_telegram_links (id, user_id, telegram_user_id, telegram_chat_id, linked_at, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id, user_id, telegram_user_id, telegram_chat_id, linked_at, created_at, updated_at,
          delivery_blocked_at, unreachable_reason`
	var out domain.UserTelegramLink
	err = tx.QueryRow(ctx, ins,
		link.ID, link.UserID, link.TelegramUserID, link.TelegramChatID,
		link.LinkedAt, link.CreatedAt, link.UpdatedAt,
	).Scan(
		&out.ID, &out.UserID, &out.TelegramUserID, &out.TelegramChatID,
		&out.LinkedAt, &out.CreatedAt, &out.UpdatedAt,
		&out.DeliveryBlockedAt, &out.UnreachableReason,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			switch pgErr.ConstraintName {
			case "user_telegram_links_telegram_user_id_uidx":
				return domain.UserTelegramLink{}, ErrTelegramUserTaken
			case "user_telegram_links_user_id_uidx":
				return domain.UserTelegramLink{}, ErrUserAlreadyLinked
			}
			return domain.UserTelegramLink{}, ErrTelegramUserTaken
		}
		return domain.UserTelegramLink{}, err
	}

	tag, err := tx.Exec(ctx, `
UPDATE telegram_link_tokens SET used_at = $2 WHERE id = $1 AND used_at IS NULL`, tok.ID, now)
	if err != nil {
		return domain.UserTelegramLink{}, err
	}
	if tag.RowsAffected() != 1 {
		return domain.UserTelegramLink{}, ErrTokenAlreadyUsed
	}
	return out, nil
}

// Lookup helpers used by service-layer error mapping outside the transaction path.
var (
	ErrTokenExpired     = errors.New("telegram link token expired")
	ErrTokenAlreadyUsed = errors.New("telegram link token already used")
	ErrTokenNotFound    = errors.New("telegram link token not found")
)
