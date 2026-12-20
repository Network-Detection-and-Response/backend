package handlers

import (
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/Network-Detection-and-Response/backend/internal/http/middleware"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	"github.com/Network-Detection-and-Response/backend/internal/service/flows"
	"github.com/Network-Detection-and-Response/backend/internal/service/ingestion"
	"github.com/gin-gonic/gin"
)

// FlowEnqueuer accepts validated batches into the processing pipeline.
type FlowEnqueuer interface {
	TryEnqueue(job ingestion.BatchJob) bool
}

// Flows handles POST /api/v1/flows (ingest) and GET /api/v1/flows (recent list).
type Flows struct {
	Enqueuer         FlowEnqueuer
	MaxFlowsPerBatch int
	ListService      *flows.Service
}

// AcceptBatch validates the sensor payload and enqueues it for async persistence.
// Returns 202 only after a successful enqueue; 503 when the queue is full.
func (h *Flows) AcceptBatch(c *gin.Context) {
	raw, err := io.ReadAll(c.Request.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			response.WriteError(c, http.StatusRequestEntityTooLarge, response.CodePayloadTooLarge, "request body exceeds size limit")
			return
		}
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "unable to read request body")
		return
	}

	job, err := ingestion.DecodeAndValidate(raw, h.MaxFlowsPerBatch)
	if err != nil {
		var ve *ingestion.ValidationError
		if errors.As(err, &ve) {
			status := http.StatusBadRequest
			code := response.CodeValidation
			if ve.Code == "PAYLOAD_TOO_LARGE" {
				status = http.StatusRequestEntityTooLarge
				code = response.CodePayloadTooLarge
			}
			response.WriteError(c, status, code, ve.Message)
			return
		}
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
		return
	}

	deviceID, okDevice := middleware.DeviceIDFromContext(c)
	orgID, okOrg := middleware.SensorOrganizationIDFromContext(c)
	if !okDevice || !okOrg {
		response.WriteUnauthorized(c, "invalid sensor API key")
		return
	}
	// Ownership is always taken from authenticated device credentials — never from JSON body.
	if authDev, ok := middleware.AuthenticatedDeviceFromContext(c); ok {
		job.SensorID = authDev.Device.SensorID
	}
	job.OrganizationID = orgID
	job.DeviceID = deviceID
	for i := range job.Flows {
		job.Flows[i].OrganizationID = orgID
		job.Flows[i].DeviceID = deviceID
		job.Flows[i].SensorID = job.SensorID
	}

	if h.Enqueuer == nil || !h.Enqueuer.TryEnqueue(job) {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeQueueFull,
			"processing queue is full; retry later")
		return
	}

	response.WriteData(c, http.StatusAccepted, gin.H{
		"batch_id":       job.BatchID.String(),
		"accepted_flows": len(job.Flows),
		"status":         "accepted",
	})
}

// List handles GET /api/v1/flows — recent flows for the dashboard.
// Query: limit (1..200, default 50), offset (>=0, default 0). Sorted observed_at DESC.
func (h *Flows) List(c *gin.Context) {
	if h.ListService == nil {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "flows list unavailable")
		return
	}

	limitRaw := c.DefaultQuery("limit", strconv.Itoa(flows.DefaultLimit))
	limit, err := strconv.Atoi(limitRaw)
	if err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "limit must be an integer")
		return
	}
	offsetRaw := c.DefaultQuery("offset", "0")
	offset, err := strconv.Atoi(offsetRaw)
	if err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "offset must be an integer")
		return
	}

	orgID, ok := middleware.OrganizationIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	result, err := h.ListService.List(c.Request.Context(), flows.ListQuery{
		OrganizationID: orgID,
		Limit:          limit,
		Offset:         offset,
	})
	if err != nil {
		if errors.Is(err, flows.ErrValidation) {
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
			return
		}
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to list flows")
		return
	}

	response.WriteData(c, http.StatusOK, gin.H{
		"items": result.Items,
		"total": result.Total,
		"pagination": gin.H{
			"total":  result.Total,
			"limit":  result.Limit,
			"offset": result.Offset,
		},
	})
}
