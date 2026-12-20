package handlers

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/http/middleware"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	"github.com/Network-Detection-and-Response/backend/internal/service/orgs"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Organizations handles current-organization APIs.
type Organizations struct {
	Service *orgs.Service
}

type memberBody struct {
	Login string `json:"login"`
	Role  string `json:"role"`
}

type memberRoleBody struct {
	Role string `json:"role"`
}

// Current handles GET /api/v1/organizations/current.
func (h *Organizations) Current(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	userID, uok := middleware.UserIDFromContext(c)
	if !ok || !uok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	view, err := h.Service.GetCurrent(c.Request.Context(), orgID, userID)
	if err != nil {
		if errors.Is(err, orgs.ErrNotFound) {
			response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "organization not found")
			return
		}
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to load organization")
		return
	}
	response.WriteData(c, http.StatusOK, view)
}

// Members handles GET /api/v1/organizations/current/members.
func (h *Organizations) Members(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	items, err := h.Service.ListMembers(c.Request.Context(), orgID)
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to list members")
		return
	}
	response.WriteData(c, http.StatusOK, gin.H{"items": items})
}

// AddMember handles POST /api/v1/organizations/current/members.
func (h *Organizations) AddMember(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	userID, uok := middleware.UserIDFromContext(c)
	role, _ := middleware.OrgRoleFromContext(c)
	if !ok || !uok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	if !domain.CanManageMembers(role) {
		response.WriteError(c, http.StatusForbidden, "FORBIDDEN", "insufficient permissions")
		return
	}
	var req memberBody
	if err := c.ShouldBindJSON(&req); err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid JSON body")
		return
	}
	view, err := h.Service.AddMember(c.Request.Context(), orgID, userID, strings.TrimSpace(req.Login), req.Role)
	if err != nil {
		switch {
		case errors.Is(err, orgs.ErrValidation):
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
		case errors.Is(err, orgs.ErrNotFound):
			response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "user not found")
		case errors.Is(err, orgs.ErrConflict):
			response.WriteError(c, http.StatusConflict, response.CodeConflict, err.Error())
		default:
			response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to add member")
		}
		return
	}
	response.WriteData(c, http.StatusCreated, view)
}

// UpdateMember handles PATCH /api/v1/organizations/current/members/:userId.
func (h *Organizations) UpdateMember(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	actorID, uok := middleware.UserIDFromContext(c)
	role, _ := middleware.OrgRoleFromContext(c)
	if !ok || !uok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	if !domain.CanManageMembers(role) {
		response.WriteError(c, http.StatusForbidden, "FORBIDDEN", "insufficient permissions")
		return
	}
	targetID, err := uuid.Parse(c.Param("userId"))
	if err != nil {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "member not found")
		return
	}
	var req memberRoleBody
	if err := c.ShouldBindJSON(&req); err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid JSON body")
		return
	}
	if err := h.Service.UpdateMemberRole(c.Request.Context(), orgID, actorID, targetID, req.Role); err != nil {
		switch {
		case errors.Is(err, orgs.ErrValidation):
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
		case errors.Is(err, orgs.ErrNotFound):
			response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "member not found")
		default:
			response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to update member")
		}
		return
	}
	response.WriteData(c, http.StatusOK, gin.H{"status": "updated"})
}

// RemoveMember handles DELETE /api/v1/organizations/current/members/:userId.
func (h *Organizations) RemoveMember(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	actorID, uok := middleware.UserIDFromContext(c)
	role, _ := middleware.OrgRoleFromContext(c)
	if !ok || !uok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	if !domain.CanManageMembers(role) {
		response.WriteError(c, http.StatusForbidden, "FORBIDDEN", "insufficient permissions")
		return
	}
	targetID, err := uuid.Parse(c.Param("userId"))
	if err != nil {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "member not found")
		return
	}
	if err := h.Service.RemoveMember(c.Request.Context(), orgID, actorID, targetID); err != nil {
		switch {
		case errors.Is(err, orgs.ErrValidation):
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
		case errors.Is(err, orgs.ErrNotFound):
			response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "member not found")
		default:
			response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to remove member")
		}
		return
	}
	response.WriteData(c, http.StatusOK, gin.H{"status": "revoked"})
}
