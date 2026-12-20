package middleware

import (
	"strings"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	ContextOrganizationIDKey = "auth_organization_id"
	ContextMembershipKey     = "auth_membership"
	ContextOrgRoleKey        = "auth_org_role"
	ContextOrganizationKey   = "auth_organization"

	HeaderOrganizationID = "X-NDR-Organization-Id"
)

// TenantResolver loads memberships for the authenticated user.
type TenantResolver interface {
	ListActiveMembershipsByUserID(c *gin.Context, userID uuid.UUID) ([]domain.OrganizationMembership, []domain.Organization, error)
}

// RequireTenant resolves the active organization from membership.
// Organization id may come from X-NDR-Organization-Id header (must be a membership);
// otherwise the first non-system active organization is selected.
// System/legacy organizations are never selected for normal dashboard access.
func RequireTenant(resolve TenantResolver) gin.HandlerFunc {
	return func(c *gin.Context) {
		userID, ok := UserIDFromContext(c)
		if !ok {
			response.WriteUnauthorized(c, "Требуется авторизация")
			return
		}
		memberships, orgs, err := resolve.ListActiveMembershipsByUserID(c, userID)
		if err != nil {
			response.WriteError(c, 500, response.CodeInternal, "failed to resolve organization")
			return
		}
		if len(memberships) == 0 {
			response.WriteError(c, 403, "FORBIDDEN", "no organization membership")
			return
		}

		requested := strings.TrimSpace(c.GetHeader(HeaderOrganizationID))
		var (
			chosenOrg domain.Organization
			chosenMem domain.OrganizationMembership
			found     bool
		)

		if requested != "" {
			reqID, err := uuid.Parse(requested)
			if err != nil {
				// Do not leak existence — treat as not found.
				response.WriteError(c, 404, response.CodeNotFound, "organization not found")
				return
			}
			for i := range memberships {
				if memberships[i].OrganizationID == reqID && !orgs[i].IsSystem && orgs[i].Status == domain.OrgStatusActive {
					chosenOrg = orgs[i]
					chosenMem = memberships[i]
					found = true
					break
				}
			}
			if !found {
				response.WriteError(c, 404, response.CodeNotFound, "organization not found")
				return
			}
		} else {
			for i := range memberships {
				if orgs[i].IsSystem || orgs[i].Status != domain.OrgStatusActive {
					continue
				}
				chosenOrg = orgs[i]
				chosenMem = memberships[i]
				found = true
				break
			}
			if !found {
				response.WriteError(c, 403, "FORBIDDEN", "no organization membership")
				return
			}
		}

		c.Set(ContextOrganizationIDKey, chosenOrg.ID)
		c.Set(ContextMembershipKey, chosenMem)
		c.Set(ContextOrgRoleKey, chosenMem.Role)
		c.Set(ContextOrganizationKey, chosenOrg)
		c.Next()
	}
}

// RequireRole rejects requests when the active membership role fails the check.
func RequireRole(check func(role string) bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		role, ok := OrgRoleFromContext(c)
		if !ok || !check(role) {
			response.WriteError(c, 403, "FORBIDDEN", "insufficient permissions")
			return
		}
		c.Next()
	}
}

// OrganizationIDFromContext returns the active tenant id.
func OrganizationIDFromContext(c *gin.Context) (uuid.UUID, bool) {
	v, ok := c.Get(ContextOrganizationIDKey)
	if !ok {
		return uuid.Nil, false
	}
	id, ok := v.(uuid.UUID)
	return id, ok
}

// OrgRoleFromContext returns the active membership role.
func OrgRoleFromContext(c *gin.Context) (string, bool) {
	v, ok := c.Get(ContextOrgRoleKey)
	if !ok {
		return "", false
	}
	role, ok := v.(string)
	return role, ok
}

// OrganizationFromContext returns the active organization.
func OrganizationFromContext(c *gin.Context) (domain.Organization, bool) {
	v, ok := c.Get(ContextOrganizationKey)
	if !ok {
		return domain.Organization{}, false
	}
	org, ok := v.(domain.Organization)
	return org, ok
}

// MembershipFromContext returns the active membership.
func MembershipFromContext(c *gin.Context) (domain.OrganizationMembership, bool) {
	v, ok := c.Get(ContextMembershipKey)
	if !ok {
		return domain.OrganizationMembership{}, false
	}
	m, ok := v.(domain.OrganizationMembership)
	return m, ok
}

// MapNoRowsToNotFound converts pgx.ErrNoRows to a consistent 404 (IDOR-safe).
func MapNoRowsToNotFound(err error) bool {
	return err == pgx.ErrNoRows
}
