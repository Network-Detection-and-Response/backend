package handlers

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/http/middleware"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	cmdsvc "github.com/Network-Detection-and-Response/backend/internal/service/commands"
	"github.com/Network-Detection-and-Response/backend/internal/service/pcapjobs"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// PCAP handles operator PCAP requests and sensor uploads / downloads.
type PCAP struct {
	Service *pcapjobs.Service
}

type pcapRequestBody struct {
	SensorID        string `json:"sensor_id"`
	DurationSeconds int    `json:"duration_seconds"`
	MaxBytes        int64  `json:"max_bytes"`
	BPFFilter       string `json:"bpf_filter"`
	InterfaceHint   string `json:"interface_hint"`
	IdempotencyKey  string `json:"idempotency_key"`
	RelatedIncident string `json:"related_incident"`
	RelatedNodeID   string `json:"related_node_id"`
}

// Request handles POST /api/v1/pcap/requests
func (h *PCAP) Request(c *gin.Context) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "pcap service unavailable")
		return
	}
	userID, ok := middleware.UserIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	var req pcapRequestBody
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
	cmd, err := h.Service.Request(c.Request.Context(), pcapjobs.RequestInput{
		SensorID:        req.SensorID,
		DurationSeconds: req.DurationSeconds,
		MaxBytes:        req.MaxBytes,
		BPFFilter:       req.BPFFilter,
		InterfaceHint:   req.InterfaceHint,
		CreatedBy:       &userID,
		RelatedIncident: incidentID,
		RelatedNodeID:   req.RelatedNodeID,
		IdempotencyKey:  req.IdempotencyKey,
	})
	if errors.Is(err, pcapjobs.ErrValidation) || errors.Is(err, cmdsvc.ErrValidation) {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to create pcap request")
		return
	}
	response.WriteData(c, http.StatusCreated, gin.H{
		"command": commandDTO(cmd),
		"limits": gin.H{
			"max_duration_seconds": domain.PCAPMaxDurationSeconds,
			"max_bytes":           h.Service.MaxBytes(),
		},
	})
}

// Upload handles POST /api/v1/sensor/pcap/:command_id/upload (multipart file field "file")
func (h *PCAP) Upload(c *gin.Context) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "pcap service unavailable")
		return
	}
	commandID, err := uuid.Parse(c.Param("command_id"))
	if err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid command_id")
		return
	}
	sensorID := resolveSensorID(c, c.PostForm("sensor_id"))
	if sensorID == "" {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "sensor_id is required")
		return
	}
	file, hdr, err := c.Request.FormFile("file")
	if err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "multipart file field 'file' is required")
		return
	}
	defer file.Close()

	art, err := h.Service.StoreUpload(c.Request.Context(), commandID, sensorID, hdr.Filename, file, hdr.Size)
	if errors.Is(err, pcapjobs.ErrValidation) {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
		return
	}
	if errors.Is(err, pcapjobs.ErrNotFound) {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "command not found")
		return
	}
	if errors.Is(err, pcapjobs.ErrForbidden) {
		response.WriteError(c, http.StatusForbidden, response.CodeUnauthorized, "sensor not allowed for this command")
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to store pcap")
		return
	}
	response.WriteData(c, http.StatusCreated, pcapArtifactDTO(art))
}

// GetArtifact handles GET /api/v1/pcap/artifacts/:id
func (h *PCAP) GetArtifact(c *gin.Context) {
	h.downloadOrMeta(c, false)
}

// Download handles GET /api/v1/pcap/artifacts/:id/download
func (h *PCAP) Download(c *gin.Context) {
	h.downloadOrMeta(c, true)
}

// GetByCommand handles GET /api/v1/pcap/by-command/:command_id
func (h *PCAP) GetByCommand(c *gin.Context) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "pcap service unavailable")
		return
	}
	commandID, err := uuid.Parse(c.Param("command_id"))
	if err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid command_id")
		return
	}
	art, err := h.Service.GetByCommand(c.Request.Context(), commandID)
	if errors.Is(err, pcapjobs.ErrNotFound) {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "pcap artifact not found")
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to load artifact")
		return
	}
	response.WriteData(c, http.StatusOK, pcapArtifactDTO(art))
}

func (h *PCAP) downloadOrMeta(c *gin.Context, download bool) {
	if h.Service == nil {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration, "pcap service unavailable")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "invalid artifact id")
		return
	}
	art, f, err := h.Service.OpenForDownload(c.Request.Context(), id)
	if errors.Is(err, pcapjobs.ErrNotFound) {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "pcap artifact not found")
		return
	}
	if errors.Is(err, pcapjobs.ErrForbidden) {
		response.WriteError(c, http.StatusForbidden, response.CodeUnauthorized, "access denied")
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to open pcap")
		return
	}
	defer f.Close()
	if !download {
		response.WriteData(c, http.StatusOK, pcapArtifactDTO(art))
		return
	}
	c.Header("Content-Type", art.ContentType)
	c.Header("Content-Disposition", `attachment; filename="`+art.FileName+`"`)
	c.Header("Content-Length", strconv.FormatInt(art.SizeBytes, 10))
	c.Status(http.StatusOK)
	_, _ = io.Copy(c.Writer, f)
}

func pcapArtifactDTO(a domain.PCAPArtifact) gin.H {
	return gin.H{
		"id":           a.ID.String(),
		"command_id":   a.CommandID.String(),
		"sensor_id":    a.SensorID,
		"file_name":    a.FileName,
		"size_bytes":   a.SizeBytes,
		"sha256_hex":   a.SHA256Hex,
		"content_type": a.ContentType,
		"created_at":   a.CreatedAt.UTC().Format(time.RFC3339Nano),
		"expires_at":   a.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}
}
