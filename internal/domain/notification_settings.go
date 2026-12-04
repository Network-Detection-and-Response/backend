package domain

import (
	"time"

	"github.com/google/uuid"
)

// Default notification preferences for accounts without a persisted settings row.
const (
	DefaultTelegramNotificationsEnabled = true
	DefaultMinNotificationSeverity      = SeverityHigh
)

// UserNotificationSettings stores per-account personal Telegram alert preferences.
type UserNotificationSettings struct {
	UserID          uuid.UUID
	TelegramEnabled bool
	MinSeverity     string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// DefaultUserNotificationSettings returns approved product defaults.
func DefaultUserNotificationSettings(userID uuid.UUID) UserNotificationSettings {
	return UserNotificationSettings{
		UserID:          userID,
		TelegramEnabled: DefaultTelegramNotificationsEnabled,
		MinSeverity:     DefaultMinNotificationSeverity,
	}
}

// SeverityRank orders severities for threshold comparisons (higher = more severe).
func SeverityRank(severity string) int {
	switch severity {
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	default:
		return 0
	}
}

// MeetsMinSeverity reports whether incidentSeverity is at least minSeverity.
func MeetsMinSeverity(incidentSeverity, minSeverity string) bool {
	return SeverityRank(incidentSeverity) >= SeverityRank(minSeverity)
}

// PersonalTelegramNotifyEligible is the shared eligibility rule for personal alerts
// (used by future delivery workers). FALSE_POSITIVE is always excluded.
func PersonalTelegramNotifyEligible(incidentSeverity, incidentStatus string, settings UserNotificationSettings) bool {
	if !settings.TelegramEnabled {
		return false
	}
	if incidentStatus == StatusFalsePositive {
		return false
	}
	if _, ok := ValidSeverities[incidentSeverity]; !ok {
		return false
	}
	if _, ok := ValidSeverities[settings.MinSeverity]; !ok {
		return false
	}
	return MeetsMinSeverity(incidentSeverity, settings.MinSeverity)
}
