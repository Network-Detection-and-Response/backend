package topology_test

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/Network-Detection-and-Response/backend/internal/service/topology"
	"github.com/google/uuid"
)

var testOrgID = uuid.MustParse("00000000-0000-4000-8000-000000000099")

type memTopo struct {
	nodes []domain.Node
	edges []domain.Edge
	pairs []postgres.AttackEndpointPair
}

func (m *memTopo) TopologySnapshot(ctx context.Context, q postgres.TopologyQuery) (postgres.TopologySnapshotResult, error) {
	nodes := make([]domain.Node, 0, len(m.nodes))
	for _, n := range m.nodes {
		if q.ActiveSince != nil && n.LastSeen.Before(q.ActiveSince.UTC()) {
			continue
		}
		nodes = append(nodes, n)
	}
	matched := len(nodes)
	truncated := false
	reason := ""
	if q.MaxNodes > 0 && len(nodes) > q.MaxNodes {
		truncated = true
		reason = fmt.Sprintf("max_nodes: matched %d, returning %d", matched, q.MaxNodes)
		nodes = nodes[:q.MaxNodes]
	}
	idSet := map[string]struct{}{}
	for _, n := range nodes {
		idSet[n.ID] = struct{}{}
	}
	edges := make([]domain.Edge, 0, len(m.edges))
	matchedEdges := 0
	for _, e := range m.edges {
		if q.ActiveSince != nil && e.LastSeen.Before(q.ActiveSince.UTC()) {
			continue
		}
		matchedEdges++
		if _, ok := idSet[e.SourceNodeID]; !ok {
			continue
		}
		if _, ok := idSet[e.TargetNodeID]; !ok {
			continue
		}
		edges = append(edges, e)
	}
	if q.MaxEdges > 0 && len(edges) > q.MaxEdges {
		truncated = true
		edges = edges[:q.MaxEdges]
	}
	return postgres.TopologySnapshotResult{
		Nodes: nodes, Edges: edges, Pairs: m.pairs,
		TotalNodes: len(m.nodes), TotalEdges: len(m.edges),
		MatchedNodes: matched, MatchedEdges: matchedEdges,
		Truncated: truncated, LimitReason: reason,
	}, nil
}

func defaultLimits() topology.Limits {
	return topology.Limits{MaxNodes: 500, MaxEdges: 1500, DefaultWindow: 15 * time.Minute}
}

func TestTopologyMarksCompromisedAndUnderAttack(t *testing.T) {
	srcMAC := "00:1A:2B:3C:4D:5E"
	srcIP := netip.MustParseAddr("192.168.1.50")
	dstIP := netip.MustParseAddr("10.0.0.5")
	srcID := domain.MakeOrgNodeID(testOrgID, &srcMAC, srcIP)
	dstID := domain.MakeOrgNodeID(testOrgID, nil, dstIP)
	edgeID := uuid.New()
	now := time.Now().UTC()

	store := &memTopo{
		nodes: []domain.Node{
			{ID: srcID, MACAddress: &srcMAC, IPAddress: srcIP, DeviceType: "unknown", LastSeen: now},
			{ID: dstID, IPAddress: dstIP, DeviceType: "unknown", LastSeen: now},
		},
		edges: []domain.Edge{
			{ID: edgeID, SourceNodeID: srcID, TargetNodeID: dstID, Protocol: "TCP", TotalBytes: 35000, LastSeen: now},
		},
		pairs: []postgres.AttackEndpointPair{{
			SrcIP: netip.MustParseAddr("192.168.1.50"), SrcMAC: &srcMAC,
			DstIP: netip.MustParseAddr("10.0.0.5"),
		}},
	}
	svc := topology.NewService(store, 15*time.Minute, defaultLimits())
	g, err := svc.Get(context.Background(), topology.Query{OrganizationID: testOrgID})
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Nodes) != 2 || len(g.Edges) != 1 {
		t.Fatalf("nodes=%d edges=%d", len(g.Nodes), len(g.Edges))
	}
	compromised := 0
	for _, n := range g.Nodes {
		if n.IsCompromised {
			compromised++
		}
		if n.Label == "" || n.IP == "" {
			t.Fatal("label/ip required")
		}
	}
	if compromised != 2 {
		t.Fatalf("compromised=%d", compromised)
	}
	if !g.Edges[0].IsUnderAttack || g.Edges[0].ID != edgeID.String() {
		t.Fatalf("edge=%+v", g.Edges[0])
	}
}

func TestTopologyEmptyWithoutAttacks(t *testing.T) {
	ip := netip.MustParseAddr("1.1.1.1")
	store := &memTopo{
		nodes: []domain.Node{{ID: domain.MakeOrgNodeID(testOrgID, nil, ip), IPAddress: ip, LastSeen: time.Now().UTC()}},
		edges: []domain.Edge{},
	}
	svc := topology.NewService(store, time.Minute, defaultLimits())
	g, err := svc.Get(context.Background(), topology.Query{OrganizationID: testOrgID})
	if err != nil {
		t.Fatal(err)
	}
	if g.Nodes[0].IsCompromised {
		t.Fatal("must not be compromised without active incidents")
	}
	if g.Edges == nil {
		t.Fatal("edges must be empty slice not nil for JSON")
	}
}

func TestTopologyScaleScenarios(t *testing.T) {
	sizes := []int{10, 100, 500, 1000, 6000}
	for _, n := range sizes {
		t.Run(fmt.Sprintf("nodes_%d", n), func(t *testing.T) {
			now := time.Now().UTC()
			nodes := make([]domain.Node, 0, n)
			for i := 0; i < n; i++ {
				// Spread across /16 to avoid invalid 10.x.y.z overflow in last octet.
				a := byte((i / 256) % 256)
				b := byte(i % 256)
				ip := netip.AddrFrom4([4]byte{10, 40, a, b})
				nodes = append(nodes, domain.Node{
					ID: domain.MakeOrgNodeID(testOrgID, nil, ip), IPAddress: ip, LastSeen: now,
				})
			}
			store := &memTopo{nodes: nodes}
			svc := topology.NewService(store, 15*time.Minute, topology.Limits{
				MaxNodes: 500, MaxEdges: 1500, DefaultWindow: 15 * time.Minute,
			})
			g, err := svc.Get(context.Background(), topology.Query{OrganizationID: testOrgID, Window: "all", MaxNodes: 500})
			if err != nil {
				t.Fatal(err)
			}
			wantReturned := n
			if wantReturned > 500 {
				wantReturned = 500
			}
			if len(g.Nodes) != wantReturned {
				t.Fatalf("returned=%d want=%d", len(g.Nodes), wantReturned)
			}
			if g.Meta.TotalNodes != n {
				t.Fatalf("total=%d want=%d", g.Meta.TotalNodes, n)
			}
			if n > 500 && !g.Meta.Truncated {
				t.Fatal("expected truncated for large graphs")
			}
			if n > 500 && g.Meta.LimitReason == "" {
				t.Fatal("limit_reason required")
			}
		})
	}
}

func TestTopologyIdempotentNodeIdentity(t *testing.T) {
	now := time.Now().UTC()
	ip := netip.MustParseAddr("10.1.1.1")
	id := domain.MakeOrgNodeID(testOrgID, nil, ip)
	store := &memTopo{
		nodes: []domain.Node{
			{ID: id, IPAddress: ip, LastSeen: now},
			{ID: id, IPAddress: ip, LastSeen: now}, // defensive duplicate
		},
	}
	svc := topology.NewService(store, time.Minute, defaultLimits())
	g, err := svc.Get(context.Background(), topology.Query{OrganizationID: testOrgID, Window: "all"})
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Nodes) != 1 {
		t.Fatalf("dedupe failed: %d", len(g.Nodes))
	}
}

func TestParseWindow(t *testing.T) {
	d, all, err := topology.ParseWindow("1h", 15*time.Minute)
	if err != nil || all || d != time.Hour {
		t.Fatalf("1h => %v %v %v", d, all, err)
	}
	d, all, err = topology.ParseWindow("7d", 15*time.Minute)
	if err != nil || all || d != 7*24*time.Hour {
		t.Fatalf("7d => %v %v %v", d, all, err)
	}
	_, all, err = topology.ParseWindow("all", 15*time.Minute)
	if err != nil || !all {
		t.Fatalf("all => %v %v", all, err)
	}
	_, _, err = topology.ParseWindow("nope", 15*time.Minute)
	if err == nil {
		t.Fatal("expected error")
	}
}
