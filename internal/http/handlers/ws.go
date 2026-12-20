package handlers

import (
	"github.com/Network-Detection-and-Response/backend/internal/http/middleware"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	"github.com/Network-Detection-and-Response/backend/internal/realtime"
	"github.com/gin-gonic/gin"
)

// Stream handles GET /ws/stream WebSocket upgrades for the dashboard.
type Stream struct {
	Hub *realtime.Hub
}

// Serve upgrades the connection when the hub is configured.
// Organization is taken from RequireTenant (session membership), never from a free client subscription.
func (h *Stream) Serve(c *gin.Context) {
	if h == nil || h.Hub == nil {
		c.Status(503)
		return
	}
	orgID, ok := middleware.OrganizationIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	h.Hub.ServeWS(c.Writer, c.Request, orgID)
}
