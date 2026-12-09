package domain

import (
	"encoding/json"
	"net"
	"time"

	"github.com/google/uuid"
)

const (
	IsolationActionIsolate = "isolate"
	IsolationActionRestore = "restore"

	IsolationModeDryRun  = "dry_run"
	IsolationModeEnforce = "enforce"

	IsolationStatusRequested  = "requested"
	IsolationStatusDispatched = "dispatched"
	IsolationStatusCompleted  = "completed"
	IsolationStatusFailed     = "failed"
	IsolationStatusCancelled  = "cancelled"
	IsolationStatusExpired    = "expired"

	IsolationDefaultTTLSeconds = 300
	IsolationMaxTTLSeconds     = 3600
)

// IsolationPayload is the JSON payload for isolate_host / restore_host.
type IsolationPayload struct {
	TargetIP     string `json:"target_ip"`
	Mode         string `json:"mode"`
	TTLSeconds   int    `json:"ttl_seconds"`
	Reason       string `json:"reason,omitempty"`
	ConfirmToken string `json:"confirm_token,omitempty"`
}

// IsolationAction tracks an isolation request and its outcome.
type IsolationAction struct {
	ID              uuid.UUID
	CommandID       uuid.UUID
	SensorID        string
	TargetIP        net.IP
	Action          string
	Mode            string
	Status          string
	TTLSeconds      int
	PlannedSteps    json.RawMessage
	Result          json.RawMessage
	CreatedBy       *uuid.UUID
	CreatedAt       time.Time
	ExpiresAt       time.Time
	CancelledAt     *time.Time
	RelatedIncident *uuid.UUID
	RelatedNodeID   string
}
