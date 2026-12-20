package handlers

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/http/middleware"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	"github.com/Network-Detection-and-Response/backend/internal/service/topology"
	"github.com/gin-gonic/gin"
)

// Topology handles GET /api/v1/topology.
type Topology struct {
	Service *topology.Service
}

// Get returns the observed communication graph (not a verified physical topology).
//
// Query params (all optional, additive — existing clients keep working):
//   - window: 15m|1h|6h|24h|7d|all (default from server config, usually 15m)
//   - max_nodes: positive int capped by server max
//   - max_edges: positive int capped by server max
func (h *Topology) Get(c *gin.Context) {
	orgID, ok := middleware.OrganizationIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	q := topology.Query{
		OrganizationID: orgID,
		Window:         strings.TrimSpace(c.Query("window")),
	}
	if raw := strings.TrimSpace(c.Query("max_nodes")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "max_nodes must be a positive integer")
			return
		}
		q.MaxNodes = n
	}
	if raw := strings.TrimSpace(c.Query("max_edges")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "max_edges must be a positive integer")
			return
		}
		q.MaxEdges = n
	}

	graph, err := h.Service.Get(c.Request.Context(), q)
	if err != nil {
		if strings.Contains(err.Error(), "unsupported window") || strings.Contains(err.Error(), "window must") {
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation, err.Error())
			return
		}
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "failed to load topology")
		return
	}

	nodes := make([]gin.H, 0, len(graph.Nodes))
	for _, n := range graph.Nodes {
		nodes = append(nodes, gin.H{
			"id":             n.ID,
			"label":          n.Label,
			"ip":             n.IP,
			"mac":            n.MAC,
			"device_type":    n.DeviceType,
			"is_compromised": n.IsCompromised,
			"last_seen":      n.LastSeen.Format(time.RFC3339),
		})
	}
	edges := make([]gin.H, 0, len(graph.Edges))
	for _, e := range graph.Edges {
		edges = append(edges, gin.H{
			"id":              e.ID,
			"source":          e.Source,
			"target":          e.Target,
			"protocol":        e.Protocol,
			"total_bytes":     e.TotalBytes,
			"is_under_attack": e.IsUnderAttack,
			"last_seen":       e.LastSeen.Format(time.RFC3339),
		})
	}

	meta := gin.H{
		"total_nodes":     graph.Meta.TotalNodes,
		"total_edges":     graph.Meta.TotalEdges,
		"matched_nodes":   graph.Meta.MatchedNodes,
		"matched_edges":   graph.Meta.MatchedEdges,
		"returned_nodes":  graph.Meta.ReturnedNodes,
		"returned_edges":  graph.Meta.ReturnedEdges,
		"truncated":       graph.Meta.Truncated,
		"window":          graph.Meta.Window,
		"max_nodes":       graph.Meta.MaxNodes,
		"max_edges":       graph.Meta.MaxEdges,
		"limit_reason":    graph.Meta.LimitReason,
		"attack_window":   graph.Meta.AttackWindow,
	}
	if graph.Meta.Since != nil {
		meta["since"] = graph.Meta.Since.UTC().Format(time.RFC3339)
	} else {
		meta["since"] = nil
	}

	response.WriteData(c, http.StatusOK, gin.H{
		"nodes": nodes,
		"edges": edges,
		"meta":  meta,
	})
}
