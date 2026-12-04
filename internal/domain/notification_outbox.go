package domain

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// Outbox event types for personal notification pipeline.
const (
	OutboxEventIncidentCreated = "incident.created"
)

// Outbox processing statuses (fan-out worker consumes these in later stages).
const (
	OutboxStatusPending    = "pending"
	OutboxStatusProcessing = "processing"
	OutboxStatusProcessed  = "processed"
	OutboxStatusFailed     = "failed"
)

// IncidentNotificationOutbox is a durable event that an incident was created
// and may need personal Telegram fan-out.
type IncidentNotificationOutbox struct {
	ID            uuid.UUID
	IncidentID    uuid.UUID
	EventType     string
	Payload       json.RawMessage
	Status        string
	Attempts      int
	NextAttemptAt time.Time
	LockedAt      *time.Time
	LockedBy      *string
	ProcessedAt   *time.Time
	LastError     *string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// IncidentCreatedOutboxPayload is a non-secret snapshot stored with the event.
type IncidentCreatedOutboxPayload struct {
	Severity     string  `json:"severity"`
	Status       string  `json:"status"`
	AttackClass  string  `json:"attack_class"`
	MLConfidence float64 `json:"ml_confidence"`
}

// ShouldEnqueuePersonalOutbox reports whether a newly created incident should
// produce a personal-notification outbox row (FALSE_POSITIVE never does).
func ShouldEnqueuePersonalOutbox(status string) bool {
	return status != StatusFalsePositive
}
