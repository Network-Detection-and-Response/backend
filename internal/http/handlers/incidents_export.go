package handlers

import (
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/http/middleware"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	"github.com/Network-Detection-and-Response/backend/internal/service/incidents"
	"github.com/gin-gonic/gin"
)

// utf8BOM helps Excel on Windows detect UTF-8 (Cyrillic headers/values).
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

var incidentCSVHeader = []string{
	"incident_id",
	"created_at",
	"flow_id",
	"src_ip",
	"src_mac",
	"dst_ip",
	"dst_mac",
	"attack_class",
	"severity",
	"status",
	"ml_confidence",
	"agent_verdict",
	"recommended_action",
	"context_summary",
	"protocol",
	"src_port",
	"dst_port",
	"total_packets",
	"total_bytes",
	"duration_ms",
	"sensor_id",
}

// ExportCSV handles GET /api/v1/incidents/export.
// Query: severity, status, since, until (same semantics as list). Returns text/csv.
func (h *Incidents) ExportCSV(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	result, err := h.Service.Export(c.Request.Context(), incidents.ListQuery{
		OrganizationID: orgID,
		Severity:       c.Query("severity"),
		Status:         c.Query("status"),
		Window:         c.Query("window"),
		Since:          c.Query("since"),
		Until:          c.Query("until"),
	})
	if err != nil {
		if errors.Is(err, incidents.ErrValidation) {
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
			return
		}
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to export incidents")
		return
	}

	filename := fmt.Sprintf("incidents_%s.csv", time.Now().UTC().Format("2006-01-02"))
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	c.Header("X-Export-Total", strconv.FormatInt(result.Total, 10))
	c.Header("X-Export-Returned", strconv.Itoa(len(result.Items)))
	c.Header("X-Export-Truncated", strconv.FormatBool(result.Truncated))
	c.Status(http.StatusOK)

	if _, err := c.Writer.Write(utf8BOM); err != nil {
		return
	}
	w := csv.NewWriter(c.Writer)
	if err := w.Write(incidentCSVHeader); err != nil {
		return
	}
	for _, inc := range result.Items {
		if err := w.Write(incidentCSVRow(inc)); err != nil {
			return
		}
	}
	w.Flush()
	_ = w.Error()
}

func incidentCSVRow(inc domain.Incident) []string {
	flowID := ""
	if inc.FlowID != nil {
		flowID = inc.FlowID.String()
	}
	srcMAC := ""
	if inc.SrcMAC != nil {
		srcMAC = *inc.SrcMAC
	}
	dstMAC := ""
	if inc.DstMAC != nil {
		dstMAC = *inc.DstMAC
	}
	summary := "{}"
	if len(inc.ContextSummary) > 0 {
		summary = string(inc.ContextSummary)
	}
	protocol, srcPort, dstPort, packets, bytes, duration, sensor := "", "", "", "", "", "", ""
	if inc.Flow != nil {
		protocol = inc.Flow.Protocol
		srcPort = strconv.Itoa(inc.Flow.SrcPort)
		dstPort = strconv.Itoa(inc.Flow.DstPort)
		packets = strconv.FormatInt(inc.Flow.TotalPackets, 10)
		bytes = strconv.FormatInt(inc.Flow.TotalBytes, 10)
		duration = strconv.FormatInt(inc.Flow.DurationMs, 10)
		sensor = inc.Flow.SensorID
	}
	return []string{
		inc.ID.String(),
		inc.CreatedAt.UTC().Format(time.RFC3339),
		flowID,
		inc.SrcIP.String(),
		srcMAC,
		inc.DstIP.String(),
		dstMAC,
		inc.AttackClass,
		inc.Severity,
		inc.Status,
		strconv.FormatFloat(inc.MLConfidence, 'f', 4, 64),
		inc.AgentVerdict,
		inc.RecommendedAction,
		summary,
		protocol,
		srcPort,
		dstPort,
		packets,
		bytes,
		duration,
		sensor,
	}
}
