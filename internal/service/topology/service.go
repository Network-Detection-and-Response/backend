package topology

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
)

// Store loads topology snapshot data.
type Store interface {
	TopologySnapshot(ctx context.Context, q postgres.TopologyQuery) (postgres.TopologySnapshotResult, error)
}

// Limits are server-side caps for topology responses.
type Limits struct {
	MaxNodes      int
	MaxEdges      int
	DefaultWindow time.Duration // 0 = all time by default
}

// Query is the API-facing topology request.
type Query struct {
	// Window is a named duration ("15m","1h","6h","24h","7d") or "all".
	// Empty uses Limits.DefaultWindow.
	Window   string
	MaxNodes int
	MaxEdges int
}

// Graph is the API-facing observed communication map.
type Graph struct {
	Nodes []NodeView
	Edges []EdgeView
	Meta  Meta
}

// Meta describes truncation / windowing so clients never guess silently.
type Meta struct {
	TotalNodes     int
	TotalEdges     int
	MatchedNodes   int
	MatchedEdges   int
	ReturnedNodes  int
	ReturnedEdges  int
	Truncated      bool
	Window         string
	Since          *time.Time
	MaxNodes       int
	MaxEdges       int
	LimitReason    string
	AttackWindow   string
}

type NodeView struct {
	ID            string
	Label         string
	IP            string
	MAC           *string
	DeviceType    string
	IsCompromised bool
	LastSeen      time.Time
}

type EdgeView struct {
	ID            string
	Source        string
	Target        string
	Protocol      string
	TotalBytes    int64
	IsUnderAttack bool
	LastSeen      time.Time
}

// Service builds topology views with attack flags computed for AttackWindow.
type Service struct {
	store        Store
	attackWindow time.Duration
	limits       Limits
	now          func() time.Time
}

func NewService(store Store, attackWindow time.Duration, limits Limits) *Service {
	if attackWindow <= 0 {
		attackWindow = 15 * time.Minute
	}
	if limits.MaxNodes <= 0 {
		limits.MaxNodes = 500
	}
	if limits.MaxEdges <= 0 {
		limits.MaxEdges = 1500
	}
	if limits.DefaultWindow < 0 {
		limits.DefaultWindow = 15 * time.Minute
	}
	return &Service{
		store:        store,
		attackWindow: attackWindow,
		limits:       limits,
		now:          time.Now,
	}
}

// ParseWindow resolves a window token into duration. "all" → (0, true).
// Named tokens are preferred; Go's time.ParseDuration does not support "d".
func ParseWindow(raw string, fallback time.Duration) (d time.Duration, all bool, err error) {
	token := strings.ToLower(strings.TrimSpace(raw))
	if token == "" {
		if fallback <= 0 {
			return 0, true, nil
		}
		return fallback, false, nil
	}
	if token == "all" {
		return 0, true, nil
	}
	switch token {
	case "15m":
		return 15 * time.Minute, false, nil
	case "1h":
		return time.Hour, false, nil
	case "6h":
		return 6 * time.Hour, false, nil
	case "24h":
		return 24 * time.Hour, false, nil
	case "7d":
		return 7 * 24 * time.Hour, false, nil
	default:
		d, err = time.ParseDuration(token)
		if err != nil {
			return 0, false, fmt.Errorf("unsupported window %q (use 15m|1h|6h|24h|7d|all)", raw)
		}
		if d <= 0 {
			return 0, false, fmt.Errorf("window must be positive")
		}
		return d, false, nil
	}
}

// Get returns observed nodes/edges. is_compromised / is_under_attack come from
// OPEN|ACKNOWLEDGED incidents created within AttackWindow (UTC), not from a sticky DB flag.
func (s *Service) Get(ctx context.Context, q Query) (Graph, error) {
	windowDur, all, err := ParseWindow(q.Window, s.limits.DefaultWindow)
	if err != nil {
		return Graph{}, err
	}

	maxNodes := q.MaxNodes
	if maxNodes <= 0 {
		maxNodes = s.limits.MaxNodes
	}
	if maxNodes > s.limits.MaxNodes {
		maxNodes = s.limits.MaxNodes
	}
	maxEdges := q.MaxEdges
	if maxEdges <= 0 {
		maxEdges = s.limits.MaxEdges
	}
	if maxEdges > s.limits.MaxEdges {
		maxEdges = s.limits.MaxEdges
	}

	now := s.now().UTC()
	attackSince := now.Add(-s.attackWindow)

	var activeSince *time.Time
	windowLabel := strings.ToLower(strings.TrimSpace(q.Window))
	if !all {
		t := now.Add(-windowDur)
		activeSince = &t
		if windowLabel == "" {
			windowLabel = formatWindow(windowDur)
		}
	} else {
		windowLabel = "all"
	}

	snap, err := s.store.TopologySnapshot(ctx, postgres.TopologyQuery{
		AttackSince: attackSince,
		ActiveSince: activeSince,
		MaxNodes:    maxNodes,
		MaxEdges:    maxEdges,
	})
	if err != nil {
		return Graph{}, err
	}

	compromised := map[string]struct{}{}
	attackedEdges := map[string]struct{}{}
	for _, p := range snap.Pairs {
		srcID := domain.MakeNodeID(p.SrcMAC, p.SrcIP)
		dstID := domain.MakeNodeID(p.DstMAC, p.DstIP)
		compromised[srcID] = struct{}{}
		compromised[dstID] = struct{}{}
		attackedEdges[edgeKey(srcID, dstID)] = struct{}{}
	}

	outNodes := make([]NodeView, 0, len(snap.Nodes))
	seenNode := make(map[string]struct{}, len(snap.Nodes))
	for _, n := range snap.Nodes {
		if _, dup := seenNode[n.ID]; dup {
			continue
		}
		seenNode[n.ID] = struct{}{}
		_, hit := compromised[n.ID]
		outNodes = append(outNodes, NodeView{
			ID:            n.ID,
			Label:         n.IPAddress.String(),
			IP:            n.IPAddress.String(),
			MAC:           n.MACAddress,
			DeviceType:    n.DeviceType,
			IsCompromised: hit,
			LastSeen:      n.LastSeen.UTC(),
		})
	}

	outEdges := make([]EdgeView, 0, len(snap.Edges))
	seenEdge := make(map[string]struct{}, len(snap.Edges))
	for _, e := range snap.Edges {
		if _, dup := seenEdge[e.ID.String()]; dup {
			continue
		}
		seenEdge[e.ID.String()] = struct{}{}
		_, hit := attackedEdges[edgeKey(e.SourceNodeID, e.TargetNodeID)]
		outEdges = append(outEdges, EdgeView{
			ID:            e.ID.String(),
			Source:        e.SourceNodeID,
			Target:        e.TargetNodeID,
			Protocol:      e.Protocol,
			TotalBytes:    e.TotalBytes,
			IsUnderAttack: hit,
			LastSeen:      e.LastSeen.UTC(),
		})
	}

	if outNodes == nil {
		outNodes = []NodeView{}
	}
	if outEdges == nil {
		outEdges = []EdgeView{}
	}

	meta := Meta{
		TotalNodes:    snap.TotalNodes,
		TotalEdges:    snap.TotalEdges,
		MatchedNodes:  snap.MatchedNodes,
		MatchedEdges:  snap.MatchedEdges,
		ReturnedNodes: len(outNodes),
		ReturnedEdges: len(outEdges),
		Truncated:     snap.Truncated,
		Window:        windowLabel,
		Since:         activeSince,
		MaxNodes:      maxNodes,
		MaxEdges:      maxEdges,
		LimitReason:   snap.LimitReason,
		AttackWindow:  s.attackWindow.String(),
	}

	return Graph{Nodes: outNodes, Edges: outEdges, Meta: meta}, nil
}

func formatWindow(d time.Duration) string {
	if d%(24*time.Hour) == 0 && d >= 24*time.Hour {
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	}
	if d%time.Hour == 0 && d >= time.Hour {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d%time.Minute == 0 && d >= time.Minute {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return d.String()
}

func edgeKey(src, dst string) string {
	return src + "->" + dst
}
