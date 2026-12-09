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
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Commands handles operator-facing command plane endpoints.
type Commands struct {
	Service *cmdsvc.Service
}

type createCommandRequest struct {
	SensorID        string          `json:"sensor_id"`
	CommandType     string          `json:"command_type"`
	Payload         json.RawMessage `json:"payload"`
	TTLSeconds      int             `json:"ttl_seconds"`
	IdempotencyKey  string          `json:"idempotency_key"`
	RelatedIncident string          `json:"related_incident"`
	RelatedNodeID   string          `json:"related_node_id"`
}

// Create handles POST /api/v1/commands.
func (h *Commands) Create(c *gin.Context) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "command plane unavailable")
		return
	}
	userID, ok := middleware.UserIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	var req createCommandRequest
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
	var ttl time.Duration
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	cmd, err := h.Service.Create(c.Request.Context(), cmdsvc.CreateInput{
		SensorID:        req.SensorID,
		CommandType:     req.CommandType,
		Payload:         req.Payload,
		TTL:             ttl,
		IdempotencyKey:  req.IdempotencyKey,
		CreatedBy:       &userID,
		RelatedIncident: incidentID,
		RelatedNodeID:   req.RelatedNodeID,
	})
	if errors.Is(err, cmdsvc.ErrValidation) {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to create command")
		return
	}
	response.WriteData(c, http.StatusCreated, commandDTO(cmd))
}

// Get handles GET /api/v1/commands/:id.
func (h *Commands) Get(c *gin.Context) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "command plane unavailable")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid command id")
		return
	}
	cmd, err := h.Service.Get(c.Request.Context(), id)
	if errors.Is(err, cmdsvc.ErrNotFound) {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "command not found")
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to load command")
		return
	}
	response.WriteData(c, http.StatusOK, commandDTO(cmd))
}

// Cancel handles POST /api/v1/commands/:id/cancel.
func (h *Commands) Cancel(c *gin.Context) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "command plane unavailable")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid command id")
		return
	}
	cmd, err := h.Service.Cancel(c.Request.Context(), id)
	if errors.Is(err, cmdsvc.ErrNotFound) {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "command not found")
		return
	}
	if errors.Is(err, cmdsvc.ErrConflict) {
		response.WriteError(c, http.StatusConflict, response.CodeConflict, err.Error())
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to cancel command")
		return
	}
	response.WriteData(c, http.StatusOK, commandDTO(cmd))
}

func commandDTO(cmd domain.SensorCommand) gin.H {
	dto := gin.H{
		"id":           cmd.ID.String(),
		"sensor_id":    cmd.SensorID,
		"command_type": cmd.CommandType,
		"payload":      json.RawMessage(cmd.Payload),
		"status":       cmd.Status,
		"created_at":   cmd.CreatedAt.UTC().Format(time.RFC3339Nano),
		"expires_at":   cmd.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}
	if cmd.CreatedBy != nil {
		dto["created_by"] = cmd.CreatedBy.String()
	}
	if cmd.AcknowledgedAt != nil {
		dto["acknowledged_at"] = cmd.AcknowledgedAt.UTC().Format(time.RFC3339Nano)
	}
	if cmd.StartedAt != nil {
		dto["started_at"] = cmd.StartedAt.UTC().Format(time.RFC3339Nano)
	}
	if cmd.CompletedAt != nil {
		dto["completed_at"] = cmd.CompletedAt.UTC().Format(time.RFC3339Nano)
	}
	if cmd.Result != nil {
		dto["result"] = json.RawMessage(cmd.Result)
	}
	if cmd.Error != "" {
		dto["error"] = cmd.Error
	}
	if cmd.IdempotencyKey != "" {
		dto["idempotency_key"] = cmd.IdempotencyKey
	}
	if cmd.RelatedIncident != nil {
		dto["related_incident"] = cmd.RelatedIncident.String()
	}
	if cmd.RelatedNodeID != "" {
		dto["related_node_id"] = cmd.RelatedNodeID
	}
	return dto
}
