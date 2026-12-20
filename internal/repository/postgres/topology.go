package postgres

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AttackEndpointPair is one active incident's observed endpoints (for topology flags).
type AttackEndpointPair struct {
	SrcIP  netip.Addr
	SrcMAC *string
	DstIP  netip.Addr
	DstMAC *string
}

// TopologyQuery controls which nodes/edges are returned for the topology API.
// ActiveSince=nil means "all time". MaxNodes/MaxEdges must be > 0.
type TopologyQuery struct {
	OrganizationID uuid.UUID
	AttackSince    time.Time
	ActiveSince    *time.Time
	MaxNodes       int
	MaxEdges       int
}

// TopologySnapshotResult is a bounded topology load with explicit totals.
type TopologySnapshotResult struct {
	Nodes        []domain.Node
	Edges        []domain.Edge
	Pairs        []AttackEndpointPair
	TotalNodes   int
	TotalEdges   int
	MatchedNodes int
	MatchedEdges int
	Truncated    bool
	LimitReason  string
}

// ListActiveAttackPairs returns endpoints from incidents that are still active
// (OPEN or ACKNOWLEDGED) and created_at >= since (UTC).
// Used to compute is_compromised / is_under_attack at read time.
func (s *Store) ListActiveAttackPairs(ctx context.Context, since time.Time) ([]AttackEndpointPair, error) {
	return s.ListActiveAttackPairsInOrg(ctx, uuid.Nil, since)
}

// ListActiveAttackPairsInOrg returns active incident endpoints for one organization.
func (s *Store) ListActiveAttackPairsInOrg(ctx context.Context, orgID uuid.UUID, since time.Time) ([]AttackEndpointPair, error) {
	if orgID == uuid.Nil {
		return nil, fmt.Errorf("organization_id is required")
	}
	const q = `
SELECT src_ip, src_mac::text, dst_ip, dst_mac::text
FROM incidents
WHERE organization_id = $1
  AND created_at >= $2
  AND status IN ('OPEN', 'ACKNOWLEDGED')`

	rows, err := s.pool.Query(ctx, q, orgID, since.UTC())
	if err != nil {
		return nil, fmt.Errorf("list active attack pairs: %w", err)
	}
	defer rows.Close()

	var out []AttackEndpointPair
	for rows.Next() {
		var p AttackEndpointPair
		var srcMAC, dstMAC *string
		if err := rows.Scan(&p.SrcIP, &srcMAC, &p.DstIP, &dstMAC); err != nil {
			return nil, err
		}
		p.SrcMAC = srcMAC
		p.DstMAC = dstMAC
		out = append(out, p)
	}
	return out, rows.Err()
}

// TopologySnapshot loads a bounded topology view. Totals always reflect the full
// tables; matched_* reflect the activity window before max_nodes/max_edges caps.
func (s *Store) TopologySnapshot(ctx context.Context, q TopologyQuery) (TopologySnapshotResult, error) {
	if q.MaxNodes <= 0 {
		q.MaxNodes = 500
	}
	if q.MaxEdges <= 0 {
		q.MaxEdges = 1500
	}
	if q.OrganizationID == uuid.Nil {
		return TopologySnapshotResult{}, fmt.Errorf("organization_id is required")
	}

	var out TopologySnapshotResult

	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM network_nodes WHERE organization_id = $1`, q.OrganizationID).Scan(&out.TotalNodes); err != nil {
		return TopologySnapshotResult{}, fmt.Errorf("count nodes: %w", err)
	}
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM network_edges WHERE organization_id = $1`, q.OrganizationID).Scan(&out.TotalEdges); err != nil {
		return TopologySnapshotResult{}, fmt.Errorf("count edges: %w", err)
	}

	matchedNodes, err := s.countNodesSinceOrg(ctx, q.OrganizationID, q.ActiveSince)
	if err != nil {
		return TopologySnapshotResult{}, err
	}
	out.MatchedNodes = matchedNodes

	nodes, err := s.listNodesSinceOrg(ctx, q.OrganizationID, q.ActiveSince, q.MaxNodes)
	if err != nil {
		return TopologySnapshotResult{}, err
	}
	out.Nodes = nodes

	nodeIDs := make([]string, 0, len(nodes))
	for _, n := range nodes {
		nodeIDs = append(nodeIDs, n.ID)
	}

	matchedEdges, err := s.countEdgesAmongOrg(ctx, q.OrganizationID, q.ActiveSince, nil)
	if err != nil {
		return TopologySnapshotResult{}, err
	}
	// When an activity window is set, matched edges are those whose last_seen is
	// in-window (regardless of whether both endpoints made the node cap).
	out.MatchedEdges = matchedEdges
	if q.ActiveSince == nil {
		out.MatchedEdges = out.TotalEdges
	}

	edges, err := s.listEdgesAmong(ctx, q.ActiveSince, nodeIDs, q.MaxEdges)
	if err != nil {
		return TopologySnapshotResult{}, err
	}
	out.Edges = edges

	pairs, err := s.ListActiveAttackPairsInOrg(ctx, q.OrganizationID, q.AttackSince)
	if err != nil {
		return TopologySnapshotResult{}, err
	}
	out.Pairs = pairs

	var reasons []string
	if matchedNodes > len(nodes) {
		out.Truncated = true
		reasons = append(reasons, fmt.Sprintf(
			"max_nodes: matched %d active nodes, returning %d most recently seen",
			matchedNodes, len(nodes),
		))
	}
	// Edge truncation: either matched edges exceed return, or node cap dropped edges.
	if matchedEdges > len(edges) {
		out.Truncated = true
		reasons = append(reasons, fmt.Sprintf(
			"max_edges / node subset: matched %d edges in window, returning %d",
			matchedEdges, len(edges),
		))
	}
	if len(reasons) > 0 {
		out.LimitReason = reasons[0]
		for i := 1; i < len(reasons); i++ {
			out.LimitReason += "; " + reasons[i]
		}
	}

	if out.Nodes == nil {
		out.Nodes = []domain.Node{}
	}
	if out.Edges == nil {
		out.Edges = []domain.Edge{}
	}
	return out, nil
}

func (s *Store) countNodesSinceOrg(ctx context.Context, orgID uuid.UUID, since *time.Time) (int, error) {
	var n int
	if since == nil {
		err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM network_nodes WHERE organization_id = $1`, orgID).Scan(&n)
		return n, err
	}
	err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM network_nodes WHERE organization_id = $1 AND last_seen >= $2`,
		orgID, since.UTC(),
	).Scan(&n)
	return n, err
}

func (s *Store) listNodesSinceOrg(ctx context.Context, orgID uuid.UUID, since *time.Time, limit int) ([]domain.Node, error) {
	var (
		rows pgx.Rows
		err  error
	)
	const cols = `id, organization_id, mac_address::text, ip_address, device_type, first_seen, last_seen, is_compromised, updated_at`
	if since == nil {
		rows, err = s.pool.Query(ctx, `
SELECT `+cols+`
FROM network_nodes
WHERE organization_id = $1
ORDER BY last_seen DESC, id ASC
LIMIT $2`, orgID, limit)
	} else {
		rows, err = s.pool.Query(ctx, `
SELECT `+cols+`
FROM network_nodes
WHERE organization_id = $1 AND last_seen >= $2
ORDER BY last_seen DESC, id ASC
LIMIT $3`, orgID, since.UTC(), limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list topology nodes: %w", err)
	}
	defer rows.Close()

	var out []domain.Node
	for rows.Next() {
		var n domain.Node
		var mac *string
		if err := rows.Scan(
			&n.ID, &n.OrganizationID, &mac, &n.IPAddress, &n.DeviceType,
			&n.FirstSeen, &n.LastSeen, &n.IsCompromised, &n.UpdatedAt,
		); err != nil {
			return nil, err
		}
		n.MACAddress = mac
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) countEdgesAmongOrg(ctx context.Context, orgID uuid.UUID, since *time.Time, nodeIDs []string) (int, error) {
	var n int
	if len(nodeIDs) == 0 {
		if since == nil {
			err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM network_edges WHERE organization_id = $1`, orgID).Scan(&n)
			return n, err
		}
		err := s.pool.QueryRow(ctx,
			`SELECT COUNT(*) FROM network_edges WHERE organization_id = $1 AND last_seen >= $2`,
			orgID, since.UTC(),
		).Scan(&n)
		return n, err
	}
	if since == nil {
		err := s.pool.QueryRow(ctx, `
SELECT COUNT(*) FROM network_edges
WHERE organization_id = $1 AND source_node_id = ANY($2) AND target_node_id = ANY($2)`, orgID, nodeIDs).Scan(&n)
		return n, err
	}
	err := s.pool.QueryRow(ctx, `
SELECT COUNT(*) FROM network_edges
WHERE organization_id = $1
  AND last_seen >= $2
  AND source_node_id = ANY($3)
  AND target_node_id = ANY($3)`, orgID, since.UTC(), nodeIDs).Scan(&n)
	return n, err
}

func (s *Store) countEdgesAmong(ctx context.Context, since *time.Time, nodeIDs []string) (int, error) {
	var n int
	if since == nil && len(nodeIDs) == 0 {
		err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM network_edges`).Scan(&n)
		return n, err
	}
	if len(nodeIDs) == 0 {
		if since == nil {
			err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM network_edges`).Scan(&n)
			return n, err
		}
		err := s.pool.QueryRow(ctx,
			`SELECT COUNT(*) FROM network_edges WHERE last_seen >= $1`,
			since.UTC(),
		).Scan(&n)
		return n, err
	}
	if since == nil {
		err := s.pool.QueryRow(ctx, `
SELECT COUNT(*) FROM network_edges
WHERE source_node_id = ANY($1) AND target_node_id = ANY($1)`, nodeIDs).Scan(&n)
		return n, err
	}
	err := s.pool.QueryRow(ctx, `
SELECT COUNT(*) FROM network_edges
WHERE last_seen >= $1
  AND source_node_id = ANY($2)
  AND target_node_id = ANY($2)`, since.UTC(), nodeIDs).Scan(&n)
	return n, err
}

func (s *Store) listEdgesAmong(ctx context.Context, since *time.Time, nodeIDs []string, limit int) ([]domain.Edge, error) {
	if len(nodeIDs) == 0 {
		return []domain.Edge{}, nil
	}
	var (
		rows pgx.Rows
		err  error
	)
	const cols = `id, source_node_id, target_node_id, protocol, total_bytes, total_packets, last_seen, updated_at`
	if since == nil {
		rows, err = s.pool.Query(ctx, `
SELECT `+cols+`
FROM network_edges
WHERE source_node_id = ANY($1) AND target_node_id = ANY($1)
ORDER BY last_seen DESC, id ASC
LIMIT $2`, nodeIDs, limit)
	} else {
		rows, err = s.pool.Query(ctx, `
SELECT `+cols+`
FROM network_edges
WHERE last_seen >= $1
  AND source_node_id = ANY($2)
  AND target_node_id = ANY($2)
ORDER BY last_seen DESC, id ASC
LIMIT $3`, since.UTC(), nodeIDs, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list topology edges: %w", err)
	}
	defer rows.Close()

	var out []domain.Edge
	for rows.Next() {
		var e domain.Edge
		if err := rows.Scan(
			&e.ID, &e.SourceNodeID, &e.TargetNodeID, &e.Protocol,
			&e.TotalBytes, &e.TotalPackets, &e.LastSeen, &e.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
