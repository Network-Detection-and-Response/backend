package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	cmdsvc "github.com/Network-Detection-and-Response/backend/internal/service/commands"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// SensorCommands handles sensor-authenticated command plane endpoints.
type SensorCommands struct {
	Service *cmdsvc.Service
}

type sensorAckRequest struct {
	SensorID string `json:"sensor_id"`
}

type sensorResultRequest struct {
	SensorID string          `json:"sensor_id"`
	Success  bool            `json:"success"`
	Result   json.RawMessage `json:"result"`
	Error    string          `json:"error"`
	Running  bool            `json:"running"`
}

// Poll handles GET /api/v1/sensor/commands?sensor_id=&limit=&include_inflight=
func (h *SensorCommands) Poll(c *gin.Context) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "command plane unavailable")
		return
	}
	sensorID := resolveSensorID(c, "")
	if sensorID == "" {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "sensor_id is required")
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "10"))
	includeInFlight := c.Query("include_inflight") == "1" || strings.EqualFold(c.Query("include_inflight"), "true")

	list, err := h.Service.PollForSensor(c.Request.Context(), sensorID, limit, includeInFlight)
	if errors.Is(err, cmdsvc.ErrValidation) {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to poll commands")
		return
	}
	items := make([]gin.H, 0, len(list))
	for _, cmd := range list {
		items = append(items, commandDTO(cmd))
	}
	response.WriteData(c, http.StatusOK, gin.H{"commands": items})
}

// Ack handles POST /api/v1/sensor/commands/:id/ack
func (h *SensorCommands) Ack(c *gin.Context) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "command plane unavailable")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid command id")
		return
	}
	var req sensorAckRequest
	_ = bindOptionalJSON(c, &req)
	sensorID := resolveSensorID(c, req.SensorID)
	if sensorID == "" {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "sensor_id is required")
		return
	}
	cmd, err := h.Service.Ack(c.Request.Context(), id, sensorID)
	writeCommandMutation(c, cmd, err)
}

// Result handles POST /api/v1/sensor/commands/:id/result
func (h *SensorCommands) Result(c *gin.Context) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "command plane unavailable")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid command id")
		return
	}
	var req sensorResultRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid JSON body")
		return
	}
	sensorID := resolveSensorID(c, req.SensorID)
	if sensorID == "" {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "sensor_id is required")
		return
	}

	var cmd domain.SensorCommand
	if req.Running {
		cmd, err = h.Service.MarkRunning(c.Request.Context(), id, sensorID)
	} else {
		cmd, err = h.Service.Complete(c.Request.Context(), id, sensorID, req.Success, req.Result, req.Error)
	}
	writeCommandMutation(c, cmd, err)
}

func writeCommandMutation(c *gin.Context, cmd domain.SensorCommand, err error) {
	if errors.Is(err, cmdsvc.ErrNotFound) {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "command not found")
		return
	}
	if errors.Is(err, cmdsvc.ErrConflict) {
		response.WriteError(c, http.StatusConflict, response.CodeConflict, err.Error())
		return
	}
	if errors.Is(err, cmdsvc.ErrValidation) {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "command update failed")
		return
	}
	response.WriteData(c, http.StatusOK, commandDTO(cmd))
}

func resolveSensorID(c *gin.Context, fromBody string) string {
	if s := strings.TrimSpace(fromBody); s != "" {
		return s
	}
	if s := strings.TrimSpace(c.Query("sensor_id")); s != "" {
		return s
	}
	return strings.TrimSpace(c.GetHeader("X-Sensor-Id"))
}

func bindOptionalJSON(c *gin.Context, dst any) error {
	if c.Request.Body == nil || c.Request.ContentLength == 0 {
		return nil
	}
	defer c.Request.Body.Close()
	data, err := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
	if err != nil || len(data) == 0 {
		return err
	}
	return json.Unmarshal(data, dst)
}
