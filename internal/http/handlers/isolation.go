package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/http/middleware"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	cmdsvc "github.com/Network-Detection-and-Response/backend/internal/service/commands"
	"github.com/Network-Detection-and-Response/backend/internal/service/isolationjobs"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Isolation handles operator isolation requests (dry-run by default).
type Isolation struct {
	Service *isolationjobs.Service
}

type isolationRequestBody struct {
	SensorID        string `json:"sensor_id"`
	TargetIP        string `json:"target_ip"`
	Action          string `json:"action"`
	Mode            string `json:"mode"`
	TTLSeconds      int    `json:"ttl_seconds"`
	Reason          string `json:"reason"`
	ConfirmToken    string `json:"confirm_token"`
	IdempotencyKey  string `json:"idempotency_key"`
	RelatedIncident string `json:"related_incident"`
	RelatedNodeID   string `json:"related_node_id"`
}

// Request handles POST /api/v1/isolation/actions
func (h *Isolation) Request(c *gin.Context) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "isolation service unavailable")
		return
	}
	userID, ok := middleware.UserIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	var req isolationRequestBody
	if err := c.ShouldBindJSON(&req); err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid JSON body")
		return
	}
	var incidentID *uuid.UUID
	if s := strings.TrimSpace(req.RelatedIncident); s != "" {
		id, err := uuid.Parse(s)
		if err != nil {
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "related_incident must be UUID")
			return
		}
		incidentID = &id
	}
	res, err := h.Service.Request(c.Request.Context(), isolationjobs.RequestInput{
		SensorID:        req.SensorID,
		TargetIP:        req.TargetIP,
		Action:          req.Action,
		Mode:            req.Mode,
		TTLSeconds:      req.TTLSeconds,
		Reason:          req.Reason,
		ConfirmToken:    req.ConfirmToken,
		CreatedBy:       &userID,
		RelatedIncident: incidentID,
		RelatedNodeID:   req.RelatedNodeID,
		IdempotencyKey:  req.IdempotencyKey,
	})
	if errors.Is(err, isolationjobs.ErrValidation) || errors.Is(err, cmdsvc.ErrValidation) {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
		return
	}
	if errors.Is(err, isolationjobs.ErrForbidden) {
		response.WriteError(c, http.StatusForbidden, response.CodeUnauthorized, err.Error())
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to create isolation action")
		return
	}
	response.WriteData(c, http.StatusCreated, gin.H{
		"action":          isolationDTO(res.Action),
		"command":         commandDTO(res.Command),
		"enforce_enabled": h.Service.EnforceEnabled(),
		"mode_note":       modeNote(res.Action.Mode),
	})
}

// Get handles GET /api/v1/isolation/actions/:id
func (h *Isolation) Get(c *gin.Context) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "isolation service unavailable")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid action id")
		return
	}
	a, err := h.Service.Get(c.Request.Context(), id)
	if errors.Is(err, isolationjobs.ErrNotFound) {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "isolation action not found")
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to load isolation action")
		return
	}
	response.WriteData(c, http.StatusOK, isolationDTO(a))
}

// Cancel handles POST /api/v1/isolation/actions/:id/cancel
func (h *Isolation) Cancel(c *gin.Context) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "isolation service unavailable")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid action id")
		return
	}
	a, err := h.Service.Cancel(c.Request.Context(), id)
	if errors.Is(err, isolationjobs.ErrNotFound) {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "isolation action not found")
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to cancel isolation")
		return
	}
	response.WriteData(c, http.StatusOK, isolationDTO(a))
}

// Capabilities handles GET /api/v1/isolation/capabilities
func (h *Isolation) Capabilities(c *gin.Context) {
	enforce := false
	if h.Service != nil {
		enforce = h.Service.EnforceEnabled()
	}
	response.WriteData(c, http.StatusOK, gin.H{
		"dry_run_available":  true,
		"enforce_enabled":    enforce,
		"default_mode":       domain.IsolationModeDryRun,
		"max_ttl_seconds":    domain.IsolationMaxTTLSeconds,
		"default_ttl_seconds": domain.IsolationDefaultTTLSeconds,
		"note":               "Real firewall changes require ISOLATION_ENFORCE_ENABLED=true and confirm_token=ISOLATE. Default is dry_run only.",
	})
}

func modeNote(mode string) string {
	if mode == domain.IsolationModeDryRun {
		return "Dry run: Sensor will simulate isolation without changing host firewall."
	}
	return "Enforce mode requested: Sensor may apply firewall rules if locally enabled."
}

func isolationDTO(a domain.IsolationAction) gin.H {
	dto := gin.H{
		"id":          a.ID.String(),
		"command_id":  a.CommandID.String(),
		"sensor_id":   a.SensorID,
		"target_ip":   a.TargetIP.String(),
		"action":      a.Action,
		"mode":        a.Mode,
		"status":      a.Status,
		"ttl_seconds": a.TTLSeconds,
		"created_at":  a.CreatedAt.UTC().Format(time.RFC3339Nano),
		"expires_at":  a.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}
	if a.PlannedSteps != nil {
		dto["planned_steps"] = json.RawMessage(a.PlannedSteps)
	}
	if a.Result != nil {
		dto["result"] = json.RawMessage(a.Result)
	}
	if a.CancelledAt != nil {
		dto["cancelled_at"] = a.CancelledAt.UTC().Format(time.RFC3339Nano)
	}
	if a.RelatedIncident != nil {
		dto["related_incident"] = a.RelatedIncident.String()
	}
	if a.RelatedNodeID != "" {
		dto["related_node_id"] = a.RelatedNodeID
	}
	return dto
}
