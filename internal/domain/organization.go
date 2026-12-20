package domain

import (
	"time"

	"github.com/google/uuid"
)

// Fixed system legacy organization used for pre-tenant historical data.
var LegacyOrganizationID = uuid.MustParse("00000000-0000-4000-8000-000000000001")

// Fixed production organization that owns the live Sensor after tenant cutover.
// Existing production users are members; new registrants stay in personal orgs.
var ProductionOrganizationID = uuid.MustParse("00000000-0000-4000-8000-000000000002")

// Fixed bootstrap device id for production core_switch_mirror (created by migration).
var LegacyCoreSwitchDeviceID = uuid.MustParse("00000000-0000-4000-8000-000000000010")

// Organization statuses.
const (
	OrgStatusActive    = "active"
	OrgStatusSuspended = "suspended"
	OrgStatusDeleted   = "deleted"
	OrgStatusSystem    = "system"
)

// Membership roles.
const (
	RoleOwner   = "OWNER"
	RoleAdmin   = "ADMIN"
	RoleAnalyst = "ANALYST"
	RoleViewer  = "VIEWER"
)

// Membership statuses.
const (
	MembershipActive  = "active"
	MembershipInvited = "invited"
	MembershipRevoked = "revoked"
)

// Organization is the tenant boundary for devices and telemetry.
type Organization struct {
	ID          uuid.UUID
	Name        string
	Slug        string
	Status      string
	OwnerUserID *uuid.UUID
	IsSystem    bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// OrganizationMembership binds a user to an organization with a role.
type OrganizationMembership struct {
	ID             uuid.UUID
	OrganizationID uuid.UUID
	UserID         uuid.UUID
	Role           string
	Status         string
	CreatedAt      time.Time
	UpdatedAt      time.Time
	RevokedAt      *time.Time
}

// IsActive reports whether membership grants access.
func (m OrganizationMembership) IsActive() bool {
	return m.Status == MembershipActive
}

// RoleAtLeast reports whether role is at least as privileged as required.
func RoleAtLeast(have, need string) bool {
	return roleRank(have) >= roleRank(need)
}

func roleRank(role string) int {
	switch role {
	case RoleViewer:
		return 1
	case RoleAnalyst:
		return 2
	case RoleAdmin:
		return 3
	case RoleOwner:
		return 4
	default:
		return 0
	}
}

// CanViewDashboard is true for any active membership role.
func CanViewDashboard(role string) bool {
	return roleRank(role) >= roleRank(RoleViewer)
}

// CanModifyIncidents allows OWNER/ADMIN always; ANALYST per product policy (allowed).
func CanModifyIncidents(role string) bool {
	return roleRank(role) >= roleRank(RoleAnalyst)
}

// CanManageDevices is OWNER/ADMIN.
func CanManageDevices(role string) bool {
	return roleRank(role) >= roleRank(RoleAdmin)
}

// CanManageMembers is OWNER/ADMIN.
func CanManageMembers(role string) bool {
	return roleRank(role) >= roleRank(RoleAdmin)
}

// CanDeleteOrganization is OWNER only.
func CanDeleteOrganization(role string) bool {
	return role == RoleOwner
}

// OrganizationInvite is a one-time invite token (hash stored).
type OrganizationInvite struct {
	ID              uuid.UUID
	OrganizationID  uuid.UUID
	EmailOrLogin    string
	Role            string
	TokenHash       []byte
	Status          string
	ExpiresAt       time.Time
	CreatedByUserID *uuid.UUID
	CreatedAt       time.Time
	AcceptedAt      *time.Time
	RevokedAt       *time.Time
}
