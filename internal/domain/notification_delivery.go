package domain

import (
	"math"
	"math/rand"
	"time"

	"github.com/google/uuid"
)

// Personal Telegram delivery statuses (fan-out creates pending; send worker uses the rest).
const (
	DeliveryStatusPending   = "pending"
	DeliveryStatusSending   = "sending"
	DeliveryStatusSent      = "sent"
	DeliveryStatusRetry     = "retry"
	DeliveryStatusCancelled = "cancelled"
	DeliveryStatusDead      = "dead"
)

// Default personal send retry limits (overridable via env in the worker).
const (
	DefaultPersonalSendMaxAttempts = 8
	DefaultPersonalSendRetryMaxAge = 24 * time.Hour
)

// DeliveryCancelableStatuses are not-yet-sent jobs cancelled on disable/unlink.
// "sending" is left for the send worker to re-validate via DeliverySendAllowed
// rather than racing an in-flight claim lock.
var DeliveryCancelableStatuses = []string{
	DeliveryStatusPending,
	DeliveryStatusRetry,
}

// TelegramNotificationDelivery is one personal delivery job for an incident×user.
type TelegramNotificationDelivery struct {
	ID                uuid.UUID
	IncidentID        uuid.UUID
	UserID            uuid.UUID
	ChatID            int64
	Status            string
	Attempts          int
	NextAttemptAt     time.Time
	LockedAt          *time.Time
	LastError         *string
	TelegramMessageID *int64
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// DeliveryRecipientCandidate is a linked active user considered during fan-out.
type DeliveryRecipientCandidate struct {
	UserID   uuid.UUID
	ChatID   int64
	Settings UserNotificationSettings
}

// DeliverySendAllowed is the mandatory pre-SendMessage re-check for stage 3.4+.
// Snapshot chat_id alone is never sufficient to send: user must still be active,
// linked with the same chat_id, reachable, enabled, and severity/status must still pass.
func DeliverySendAllowed(
	delivery TelegramNotificationDelivery,
	userActive bool,
	link *UserTelegramLink,
	settings UserNotificationSettings,
	incidentSeverity, incidentStatus string,
) bool {
	switch delivery.Status {
	case DeliveryStatusPending, DeliveryStatusRetry, DeliveryStatusSending:
	default:
		return false
	}
	if !userActive {
		return false
	}
	if link == nil {
		return false
	}
	if link.UserID != delivery.UserID {
		return false
	}
	if link.TelegramChatID == 0 || link.TelegramChatID != delivery.ChatID {
		return false
	}
	if !IsTelegramLinkReachable(link) {
		return false
	}
	return PersonalTelegramNotifyEligible(incidentSeverity, incidentStatus, settings)
}

// DeliveryCancelReason explains a pre-send cancellation without secrets.
func DeliveryCancelReason(
	delivery TelegramNotificationDelivery,
	userActive bool,
	link *UserTelegramLink,
	settings UserNotificationSettings,
	incidentSeverity, incidentStatus string,
) string {
	switch delivery.Status {
	case DeliveryStatusPending, DeliveryStatusRetry, DeliveryStatusSending:
	default:
		return "cancelled: delivery not in sendable state"
	}
	if !userActive {
		return "cancelled: user inactive"
	}
	if link == nil {
		return "cancelled: telegram unlinked"
	}
	if link.UserID != delivery.UserID {
		return "cancelled: telegram link user mismatch"
	}
	if link.TelegramChatID == 0 || link.TelegramChatID != delivery.ChatID {
		return "cancelled: telegram chat_id mismatch"
	}
	if !IsTelegramLinkReachable(link) {
		return "cancelled: telegram link unreachable"
	}
	if incidentStatus == StatusFalsePositive {
		return "cancelled: incident false positive"
	}
	if !settings.TelegramEnabled {
		return "cancelled: notifications disabled"
	}
	if !MeetsMinSeverity(incidentSeverity, settings.MinSeverity) {
		return "cancelled: severity below min_severity"
	}
	return "cancelled: eligibility failed"
}

// PersonalSendBackoff returns exponential backoff with jitter for temporary send failures.
// attempt is 1-based (after the failed try). Cap is 15 minutes.
func PersonalSendBackoff(base time.Duration, attempt int) time.Duration {
	if base <= 0 {
		base = 500 * time.Millisecond
	}
	if attempt < 1 {
		attempt = 1
	}
	exp := math.Pow(2, float64(attempt-1))
	delay := time.Duration(float64(base) * exp)
	const capDelay = 15 * time.Minute
	if delay > capDelay {
		delay = capDelay
	}
	// Full jitter in [0.5, 1.5) × delay.
	jitter := 0.5 + rand.Float64()
	return time.Duration(float64(delay) * jitter)
}

// PersonalSendRetryExhausted reports whether attempts or age limits are exceeded.
func PersonalSendRetryExhausted(attempts, maxAttempts int, createdAt, now time.Time, maxAge time.Duration) bool {
	if maxAttempts <= 0 {
		maxAttempts = DefaultPersonalSendMaxAttempts
	}
	if maxAge <= 0 {
		maxAge = DefaultPersonalSendRetryMaxAge
	}
	if attempts >= maxAttempts {
		return true
	}
	if !createdAt.IsZero() && now.Sub(createdAt) >= maxAge {
		return true
	}
	return false
}

// FormatCancelError truncates diagnostic text for last_error storage.
func FormatCancelError(reason string) string {
	if len(reason) > 500 {
		return reason[:500]
	}
	return reason
}

// IsDeliveryCancelable reports whether a delivery may be cancelled on disable/unlink.
func IsDeliveryCancelable(status string) bool {
	return status == DeliveryStatusPending || status == DeliveryStatusRetry
}

// SelectEligibleRecipients filters linked candidates with the shared Stage 3.1 helper.
func SelectEligibleRecipients(
	incidentSeverity, incidentStatus string,
	candidates []DeliveryRecipientCandidate,
) []DeliveryRecipientCandidate {
	if len(candidates) == 0 {
		return nil
	}
	out := make([]DeliveryRecipientCandidate, 0, len(candidates))
	for _, c := range candidates {
		if c.ChatID == 0 {
			continue
		}
		if PersonalTelegramNotifyEligible(incidentSeverity, incidentStatus, c.Settings) {
			out = append(out, c)
		}
	}
	return out
}
