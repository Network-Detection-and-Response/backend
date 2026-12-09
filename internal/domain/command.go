package domain

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Sensor command types (closed set — no arbitrary remote shell).
const (
	CommandTypePCAPCapture  = "pcap_capture"
	CommandTypeIsolateHost  = "isolate_host"
	CommandTypeRestoreHost  = "restore_host"
)

// Sensor command lifecycle statuses.
const (
	CommandStatusPending   = "pending"
	CommandStatusAcked     = "acked"
	CommandStatusRunning   = "running"
	CommandStatusSucceeded = "succeeded"
	CommandStatusFailed    = "failed"
	CommandStatusCancelled = "cancelled"
	CommandStatusExpired   = "expired"
)

// ValidCommandTypes is the allowlist for command_type.
var ValidCommandTypes = map[string]struct{}{
	CommandTypePCAPCapture: {},
	CommandTypeIsolateHost: {},
	CommandTypeRestoreHost: {},
}

// TerminalCommandStatuses cannot transition further (except audit).
var TerminalCommandStatuses = map[string]struct{}{
	CommandStatusSucceeded: {},
	CommandStatusFailed:    {},
	CommandStatusCancelled: {},
	CommandStatusExpired:   {},
}

// SensorCommand is a Backend→Sensor work item delivered via polling.
type SensorCommand struct {
	ID              uuid.UUID
	SensorID        string
	CommandType     string
	Payload         json.RawMessage
	Status          string
	CreatedBy       *uuid.UUID
	CreatedAt       time.Time
	ExpiresAt       time.Time
	AcknowledgedAt  *time.Time
	StartedAt       *time.Time
	CompletedAt     *time.Time
	Result          json.RawMessage
	Error           string
	IdempotencyKey  string
	RelatedIncident *uuid.UUID
	RelatedNodeID   string
}

// SensorCommandAudit is an immutable event for a command.
type SensorCommandAudit struct {
	ID        uuid.UUID
	CommandID uuid.UUID
	EventType string
	Actor     string
	Details   json.RawMessage
	CreatedAt time.Time
}

const (
	CommandActorOperator = "operator"
	CommandActorSensor   = "sensor"
	CommandActorSystem   = "system"
)

// IsTerminal reports whether status is final.
func IsTerminalCommandStatus(status string) bool {
	_, ok := TerminalCommandStatuses[status]
	return ok
}

// CanAck reports whether pending → acked is allowed.
func CanAckCommand(status string) error {
	switch status {
	case CommandStatusPending:
		return nil
	case CommandStatusAcked, CommandStatusRunning:
		return nil // idempotent re-ack
	default:
		if IsTerminalCommandStatus(status) {
			return fmt.Errorf("command already %s", status)
		}
		return fmt.Errorf("cannot ack from status %s", status)
	}
}

// CanMarkRunning reports whether acked → running is allowed.
func CanMarkRunning(status string) error {
	switch status {
	case CommandStatusAcked, CommandStatusRunning:
		return nil
	case CommandStatusPending:
		return fmt.Errorf("command must be acknowledged before running")
	default:
		return fmt.Errorf("cannot mark running from status %s", status)
	}
}

// CanComplete reports whether → succeeded/failed is allowed.
func CanCompleteCommand(status string) error {
	switch status {
	case CommandStatusAcked, CommandStatusRunning:
		return nil
	case CommandStatusSucceeded, CommandStatusFailed:
		return nil // idempotent
	default:
		return fmt.Errorf("cannot complete from status %s", status)
	}
}

// CanCancelCommand reports whether operator cancel is allowed.
func CanCancelCommand(status string) error {
	switch status {
	case CommandStatusPending, CommandStatusAcked:
		return nil
	case CommandStatusCancelled:
		return nil // idempotent
	default:
		return fmt.Errorf("cannot cancel from status %s", status)
	}
}

// IsExpiredAt reports whether the command past expires_at and not yet terminal.
func (c SensorCommand) IsExpiredAt(now time.Time) bool {
	if IsTerminalCommandStatus(c.Status) {
		return c.Status == CommandStatusExpired
	}
	return !now.Before(c.ExpiresAt)
}
