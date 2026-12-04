package domain

import (
	"time"

	"github.com/google/uuid"
)

// UserTelegramLink binds an NDR user to a Telegram account for notifications.
type UserTelegramLink struct {
	ID             uuid.UUID
	UserID         uuid.UUID
	TelegramUserID int64
	TelegramChatID int64
	LinkedAt       time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// TelegramLinkToken is a one-time bind token persisted as a SHA-256 digest only.
type TelegramLinkToken struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	TokenHash []byte
	ExpiresAt time.Time
	UsedAt    *time.Time
	CreatedAt time.Time
}

// IsUsable reports whether the token is unused and not expired at now.
func (t TelegramLinkToken) IsUsable(now time.Time) bool {
	if t.UsedAt != nil {
		return false
	}
	return now.Before(t.ExpiresAt)
}
