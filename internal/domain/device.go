package domain

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// Device lifecycle statuses.
const (
	DevicePendingEnrollment = "pending_enrollment"
	DeviceActive            = "active"
	DeviceOffline           = "offline"
	DeviceRevoked           = "revoked"
	DeviceError             = "error"
)

// Device API key statuses.
const (
	DeviceKeyActive  = "active"
	DeviceKeyRevoked = "revoked"
	DeviceKeyRotated = "rotated"
)

// Enrollment token statuses.
const (
	EnrollmentPending = "pending"
	EnrollmentUsed    = "used"
	EnrollmentRevoked = "revoked"
	EnrollmentExpired = "expired"
)

// Device is a sensor endpoint owned by exactly one organization.
type Device struct {
	ID              uuid.UUID
	OrganizationID  uuid.UUID
	CreatedByUserID *uuid.UUID
	Name            string
	SensorID        string
	Status          string
	CreatedAt       time.Time
	UpdatedAt       time.Time
	LastSeenAt      *time.Time
	LastFlowAt      *time.Time
	RevokedAt       *time.Time
	FlowCount       int64
	Metadata        json.RawMessage
}

// HasActiveCredentialCapability is true when the device may send flows.
func (d Device) CanIngest() bool {
	return d.Status != DeviceRevoked && d.RevokedAt == nil
}

// DeviceAPIKey is a hashed per-device credential (plaintext never stored).
type DeviceAPIKey struct {
	ID              uuid.UUID
	DeviceID        uuid.UUID
	OrganizationID  uuid.UUID
	KeyID           string
	SecretHash      []byte
	Status          string
	CreatedAt       time.Time
	RevokedAt       *time.Time
	LastUsedAt      *time.Time
	CreatedByUserID *uuid.UUID
}

// IsUsable reports whether the key may authorize sensor requests.
func (k DeviceAPIKey) IsUsable() bool {
	return k.Status == DeviceKeyActive && k.RevokedAt == nil
}

// DeviceEnrollmentToken is a one-time hashed bootstrap token.
type DeviceEnrollmentToken struct {
	ID              uuid.UUID
	DeviceID        uuid.UUID
	OrganizationID  uuid.UUID
	TokenHash       []byte
	Status          string
	ExpiresAt       time.Time
	CreatedAt       time.Time
	UsedAt          *time.Time
	RevokedAt       *time.Time
	CreatedByUserID *uuid.UUID
}

// IsExchangeable reports whether the token may be exchanged right now.
func (t DeviceEnrollmentToken) IsExchangeable(now time.Time) bool {
	if t.Status != EnrollmentPending || t.RevokedAt != nil || t.UsedAt != nil {
		return false
	}
	return now.Before(t.ExpiresAt)
}

// AuthenticatedDevice is the trusted sensor identity resolved from an API key.
type AuthenticatedDevice struct {
	Device         Device
	Organization   Organization
	APIKeyID       uuid.UUID
	KeyID          string
	LegacyFallback bool
}

// SecurityAuditEntry records a sensitive multi-tenant operation (no secrets).
type SecurityAuditEntry struct {
	ID             uuid.UUID
	ActorUserID    *uuid.UUID
	OrganizationID *uuid.UUID
	DeviceID       *uuid.UUID
	Action         string
	Metadata       json.RawMessage
	CreatedAt      time.Time
}

// Audit action names.
const (
	AuditOrgCreated           = "organization.created"
	AuditMemberAdded          = "organization.member_added"
	AuditMemberRoleChanged    = "organization.member_role_changed"
	AuditMemberRevoked        = "organization.member_revoked"
	AuditDeviceCreated        = "device.created"
	AuditEnrollmentCreated    = "device.enrollment_created"
	AuditEnrollmentUsed       = "device.enrollment_used"
	AuditEnrollmentRevoked    = "device.enrollment_revoked"
	AuditAPIKeyCreated        = "device.api_key_created"
	AuditAPIKeyRotated        = "device.api_key_rotated"
	AuditAPIKeyRevoked        = "device.api_key_revoked"
	AuditDeviceRevoked        = "device.revoked"
	AuditCrossTenantDenied    = "access.cross_tenant_denied"
	AuditLegacyDataTransfer   = "legacy.data_transferred"
	AuditInviteCreated        = "organization.invite_created"
	AuditInviteAccepted       = "organization.invite_accepted"
)
