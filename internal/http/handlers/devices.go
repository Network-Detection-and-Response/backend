package handlers

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/http/middleware"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	"github.com/Network-Detection-and-Response/backend/internal/service/devices"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Devices handles organization device management APIs.
type Devices struct {
	Service *devices.Service
}

type createDeviceRequest struct {
	Name     string `json:"name"`
	SensorID string `json:"sensor_id"`
}

type enrollRequest struct {
	EnrollmentToken string `json:"enrollment_token"`
	SensorID        string `json:"sensor_id"`
}

// List handles GET /api/v1/devices.
func (h *Devices) List(c *gin.Context) {
	orgID, userOK := middleware.OrganizationIDFromContext(c)
	if !userOK {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	items, err := h.Service.List(c.Request.Context(), orgID)
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to list devices")
		return
	}
	response.WriteData(c, http.StatusOK, gin.H{"items": items})
}

// Create handles POST /api/v1/devices.
func (h *Devices) Create(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	userID, uok := middleware.UserIDFromContext(c)
	role, _ := middleware.OrgRoleFromContext(c)
	if !ok || !uok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	if !domain.CanManageDevices(role) {
		response.WriteError(c, http.StatusForbidden, "FORBIDDEN", "insufficient permissions")
		return
	}
	var req createDeviceRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid JSON body")
		return
	}
	result, err := h.Service.Create(c.Request.Context(), orgID, userID, devices.CreateDeviceInput{
		Name: req.Name, SensorID: req.SensorID,
	})
	if err != nil {
		switch {
		case errors.Is(err, devices.ErrValidation):
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
		case errors.Is(err, devices.ErrConflict):
			response.WriteError(c, http.StatusConflict, response.CodeConflict, err.Error())
		default:
			response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to create device")
		}
		return
	}
	response.WriteData(c, http.StatusCreated, result)
}

// Get handles GET /api/v1/devices/:id.
func (h *Devices) Get(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "device not found")
		return
	}
	view, err := h.Service.Get(c.Request.Context(), orgID, id)
	if err != nil {
		if errors.Is(err, devices.ErrNotFound) {
			response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "device not found")
			return
		}
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to load device")
		return
	}
	response.WriteData(c, http.StatusOK, view)
}

// CreateEnrollmentToken handles POST /api/v1/devices/:id/enrollment-tokens.
func (h *Devices) CreateEnrollmentToken(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	userID, uok := middleware.UserIDFromContext(c)
	role, _ := middleware.OrgRoleFromContext(c)
	if !ok || !uok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	if !domain.CanManageDevices(role) {
		response.WriteError(c, http.StatusForbidden, "FORBIDDEN", "insufficient permissions")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "device not found")
		return
	}
	token, expires, tokenID, err := h.Service.CreateEnrollmentToken(c.Request.Context(), orgID, id, userID)
	if err != nil {
		if errors.Is(err, devices.ErrNotFound) {
			response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "device not found")
			return
		}
		if errors.Is(err, devices.ErrValidation) {
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
			return
		}
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to create enrollment token")
		return
	}
	response.WriteData(c, http.StatusCreated, gin.H{
		"enrollment_token":      token,
		"enrollment_expires_at": expires.UTC().Format("2006-01-02T15:04:05Z"),
		"enrollment_token_id":   tokenID.String(),
	})
}

// RevokePendingEnrollment handles POST /api/v1/devices/:id/enrollment-tokens/revoke-pending.
func (h *Devices) RevokePendingEnrollment(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	userID, uok := middleware.UserIDFromContext(c)
	role, _ := middleware.OrgRoleFromContext(c)
	if !ok || !uok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	if !domain.CanManageDevices(role) {
		response.WriteError(c, http.StatusForbidden, "FORBIDDEN", "insufficient permissions")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "device not found")
		return
	}
	if err := h.Service.RevokePendingEnrollment(c.Request.Context(), orgID, id, userID); err != nil {
		if errors.Is(err, devices.ErrNotFound) {
			response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "device not found")
			return
		}
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to revoke enrollment")
		return
	}
	response.WriteData(c, http.StatusOK, gin.H{"status": "revoked"})
}

// Revoke handles POST /api/v1/devices/:id/revoke.
func (h *Devices) Revoke(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	userID, uok := middleware.UserIDFromContext(c)
	role, _ := middleware.OrgRoleFromContext(c)
	if !ok || !uok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	if !domain.CanManageDevices(role) {
		response.WriteError(c, http.StatusForbidden, "FORBIDDEN", "insufficient permissions")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "device not found")
		return
	}
	if err := h.Service.RevokeDevice(c.Request.Context(), orgID, id, userID); err != nil {
		if errors.Is(err, devices.ErrNotFound) {
			response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "device not found")
			return
		}
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to revoke device")
		return
	}
	response.WriteData(c, http.StatusOK, gin.H{"status": "revoked"})
}

// RotateAPIKey handles POST /api/v1/devices/:id/api-keys/rotate.
func (h *Devices) RotateAPIKey(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	userID, uok := middleware.UserIDFromContext(c)
	role, _ := middleware.OrgRoleFromContext(c)
	if !ok || !uok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	if !domain.CanManageDevices(role) {
		response.WriteError(c, http.StatusForbidden, "FORBIDDEN", "insufficient permissions")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "device not found")
		return
	}
	plaintext, err := h.Service.RotateAPIKey(c.Request.Context(), orgID, id, userID)
	if err != nil {
		if errors.Is(err, devices.ErrNotFound) {
			response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "device not found")
			return
		}
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to rotate api key")
		return
	}
	response.WriteData(c, http.StatusOK, gin.H{
		"api_key": plaintext,
		"warning": "api_key is shown once; store it securely on the sensor",
	})
}

// Enroll handles POST /api/v1/devices/enroll (public, one-time token exchange).
func (h *Devices) Enroll(c *gin.Context) {
	var req enrollRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid JSON body")
		return
	}
	deviceID, sensorID, apiKey, err := h.Service.Enroll(c.Request.Context(), strings.TrimSpace(req.EnrollmentToken), req.SensorID)
	if err != nil {
		// Uniform 404 to avoid token oracle / IDOR indicators.
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "enrollment token not found")
		return
	}
	response.WriteData(c, http.StatusOK, gin.H{
		"device_id":  deviceID,
		"sensor_id":  sensorID,
		"api_key":    apiKey,
		"warning":    "api_key is shown once; store it securely",
	})
}
