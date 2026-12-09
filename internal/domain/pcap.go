package domain

import (
	"time"

	"github.com/google/uuid"
)

// PCAP capture limits (safe defaults for local machines).
const (
	PCAPMaxDurationSeconds = 120
	PCAPDefaultDurationSec = 30
	PCAPDefaultMaxBytes    = 50 << 20 // 50 MiB
	PCAPHardMaxBytes       = 200 << 20
	PCAPDefaultRetention   = 72 * time.Hour
)

// PCAPCapturePayload is the JSON payload for command_type=pcap_capture.
type PCAPCapturePayload struct {
	DurationSeconds int    `json:"duration_seconds"`
	MaxBytes        int64  `json:"max_bytes"`
	BPFFilter       string `json:"bpf_filter,omitempty"`
	InterfaceHint   string `json:"interface_hint,omitempty"`
}

// PCAPArtifact is metadata for a stored capture file (bytes live on disk).
type PCAPArtifact struct {
	ID          uuid.UUID
	CommandID   uuid.UUID
	SensorID    string
	FileName    string
	StorageKey  string
	SizeBytes   int64
	SHA256Hex   string
	ContentType string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	DeletedAt   *time.Time
	CreatedBy   *uuid.UUID
}

// IsDownloadable reports whether the artifact may be served.
func (a PCAPArtifact) IsDownloadable(now time.Time) bool {
	if a.DeletedAt != nil {
		return false
	}
	return now.Before(a.ExpiresAt)
}
