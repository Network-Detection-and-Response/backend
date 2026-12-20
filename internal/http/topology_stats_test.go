package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	httpapi "github.com/Network-Detection-and-Response/backend/internal/http"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	authsvc "github.com/Network-Detection-and-Response/backend/internal/service/auth"
	"github.com/Network-Detection-and-Response/backend/internal/service/stats"
	"github.com/Network-Detection-and-Response/backend/internal/service/topology"
	"github.com/google/uuid"
)

type topoStore struct {
	nodes []domain.Node
	edges []domain.Edge
	pairs []postgres.AttackEndpointPair
}

func (t *topoStore) TopologySnapshot(ctx context.Context, q postgres.TopologyQuery) (postgres.TopologySnapshotResult, error) {
	nodes := make([]domain.Node, 0, len(t.nodes))
	now := time.Now().UTC()
	for _, n := range t.nodes {
		if q.ActiveSince != nil && n.LastSeen.Before(q.ActiveSince.UTC()) {
			continue
		}
		nodes = append(nodes, n)
	}
	matchedNodes := len(nodes)
	truncated := false
	reason := ""
	if q.MaxNodes > 0 && len(nodes) > q.MaxNodes {
		truncated = true
		reason = fmt.Sprintf("max_nodes: matched %d active nodes, returning %d most recently seen", matchedNodes, q.MaxNodes)
		nodes = nodes[:q.MaxNodes]
	}
	idSet := map[string]struct{}{}
	for _, n := range nodes {
		idSet[n.ID] = struct{}{}
	}
	edges := make([]domain.Edge, 0, len(t.edges))
	matchedEdges := 0
	for _, e := range t.edges {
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
		if reason == "" {
			reason = fmt.Sprintf("max_edges: matched %d, returning %d", matchedEdges, q.MaxEdges)
		}
		edges = edges[:q.MaxEdges]
	}
	_ = now
	return postgres.TopologySnapshotResult{
		Nodes:        nodes,
		Edges:        edges,
		Pairs:        t.pairs,
		TotalNodes:   len(t.nodes),
		TotalEdges:   len(t.edges),
		MatchedNodes: matchedNodes,
		MatchedEdges: matchedEdges,
		Truncated:    truncated,
		LimitReason:  reason,
	}, nil
}

type statsStore struct {
	out     postgres.OverviewStats
	buckets []postgres.MinuteBucket
}

func (s *statsStore) LoadOverviewStatsByOrg(ctx context.Context, orgID uuid.UUID, since time.Time) (postgres.OverviewStats, error) {
	_ = ctx
	_ = orgID
	_ = since
	return s.out, nil
}

func (s *statsStore) LoadMinuteBucketsByOrg(ctx context.Context, orgID uuid.UUID, since, until time.Time) ([]postgres.MinuteBucket, error) {
	_ = ctx
	_ = orgID
	_ = since
	_ = until
	return s.buckets, nil
}

func topologyStatsRouter(t *testing.T, topo *topoStore, st *statsStore) (http.Handler, *authsvc.Service) {
	t.Helper()
	cfg := testAuthConfig()
	authSvc := newTestAuthService(t)
	deps := httpapi.Dependencies{
		Config:       cfg,
		DB:           dbOK{},
		FlowEnqueuer: &memQueue{},
		TopologyService: topology.NewService(topo, cfg.AttackWindow, topology.Limits{
			MaxNodes:      cfg.TopologyMaxNodes,
			MaxEdges:      cfg.TopologyMaxEdges,
			DefaultWindow: cfg.TopologyDefaultWindow,
		}),
		StatsService: stats.NewService(st),
		AuthService:  authSvc,
	}
	wireTestHTTPBase(&deps)
	return httpapi.NewRouter(deps), authSvc
}

func TestTopologyEndpointShape(t *testing.T) {
	mac := "00:1A:2B:3C:4D:5E"
	srcIP := netip.MustParseAddr("192.168.1.50")
	dstIP := netip.MustParseAddr("10.0.0.5")
	srcID := domain.MakeOrgNodeID(testPersonalOrgID, &mac, srcIP)
	dstID := domain.MakeOrgNodeID(testPersonalOrgID, nil, dstIP)
	edgeID := uuid.New()
	now := time.Now().UTC()
	r, authSvc := topologyStatsRouter(t, &topoStore{
		nodes: []domain.Node{
			{ID: srcID, MACAddress: &mac, IPAddress: srcIP, DeviceType: "unknown", LastSeen: now},
			{ID: dstID, IPAddress: dstIP, DeviceType: "unknown", LastSeen: now},
		},
		edges: []domain.Edge{{
			ID: edgeID, SourceNodeID: srcID, TargetNodeID: dstID, Protocol: "TCP", TotalBytes: 35000,
			LastSeen: now,
		}},
		pairs: []postgres.AttackEndpointPair{{
			SrcIP: netip.MustParseAddr("192.168.1.50"), SrcMAC: &mac,
			DstIP: netip.MustParseAddr("10.0.0.5"),
		}},
	}, &statsStore{})
	token := registerSession(t, authSvc)

	req := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/topology", nil), token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	data := body["data"].(map[string]any)
	nodes := data["nodes"].([]any)
	edges := data["edges"].([]any)
	if len(nodes) != 2 || len(edges) != 1 {
		t.Fatalf("nodes=%d edges=%d", len(nodes), len(edges))
	}
	edge := edges[0].(map[string]any)
	if edge["id"] != edgeID.String() || edge["is_under_attack"] != true {
		t.Fatalf("edge=%v", edge)
	}
	node0 := nodes[0].(map[string]any)
	for _, key := range []string{"id", "label", "ip", "device_type", "is_compromised", "last_seen"} {
		if _, ok := node0[key]; !ok {
			t.Fatalf("missing node field %s", key)
		}
	}
	meta := data["meta"].(map[string]any)
	if meta["truncated"] != false {
		t.Fatalf("meta=%v", meta)
	}
	if meta["total_nodes"].(float64) != 2 {
		t.Fatalf("total_nodes=%v", meta["total_nodes"])
	}
}

func TestTopologyEndpointTruncatesLargeGraph(t *testing.T) {
	now := time.Now().UTC()
	nodes := make([]domain.Node, 0, 120)
	for i := 0; i < 120; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("10.50.0.%d", i+1))
		nodes = append(nodes, domain.Node{
			ID: domain.MakeOrgNodeID(testPersonalOrgID, nil, ip), IPAddress: ip, DeviceType: "unknown", LastSeen: now,
		})
	}
	r, authSvc := topologyStatsRouter(t, &topoStore{nodes: nodes}, &statsStore{})
	token := registerSession(t, authSvc)

	req := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/topology?window=all&max_nodes=50", nil), token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	data := body["data"].(map[string]any)
	gotNodes := data["nodes"].([]any)
	meta := data["meta"].(map[string]any)
	if len(gotNodes) != 50 {
		t.Fatalf("returned nodes=%d", len(gotNodes))
	}
	if meta["truncated"] != true {
		t.Fatalf("expected truncated meta=%v", meta)
	}
	if meta["total_nodes"].(float64) != 120 {
		t.Fatalf("total_nodes=%v", meta["total_nodes"])
	}
	if meta["matched_nodes"].(float64) != 120 {
		t.Fatalf("matched_nodes=%v", meta["matched_nodes"])
	}
	if meta["limit_reason"] == "" || meta["limit_reason"] == nil {
		t.Fatal("limit_reason required when truncated")
	}
}

func TestTopologyEndpointRejectsBadWindow(t *testing.T) {
	r, authSvc := topologyStatsRouter(t, &topoStore{}, &statsStore{})
	token := registerSession(t, authSvc)
	req := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/topology?window=nope", nil), token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d", w.Code)
	}
}

func TestStatsOverviewEndpoint(t *testing.T) {
	r, authSvc := topologyStatsRouter(t, &topoStore{}, &statsStore{out: postgres.OverviewStats{
		FlowsTotal: 2, BytesTotal: 100, PacketsTotal: 10, IncidentsTotal: 1,
		IncidentsBySeverity: map[string]int64{
			"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 1,
		},
		Protocols: []postgres.ProtocolStat{{Protocol: "TCP", Flows: 2, Bytes: 100, Packets: 10}},
		TCPFlags:  postgres.TCPFlagTotals{SYN: 5, ACK: 40, RST: 1},
		Sensors: []postgres.SensorActivity{{
			SensorID:    "core_switch_mirror",
			LastBatchAt: time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC),
			FlowsLast5m: 2, Activity: "stale",
		}},
	}})
	token := registerSession(t, authSvc)
	req := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/stats/overview?period=24h", nil), token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	data := body["data"].(map[string]any)
	if data["period"] != "24h" || data["flows_total"].(float64) != 2 {
		t.Fatalf("%v", data)
	}
	if _, ok := data["incidents_by_severity"].(map[string]any); !ok {
		t.Fatal("incidents_by_severity missing")
	}
	protocols := data["protocols"].([]any)
	if len(protocols) != 1 {
		t.Fatalf("protocols=%v", protocols)
	}
	flags := data["tcp_flags"].(map[string]any)
	if flags["syn"].(float64) != 5 || flags["ack"].(float64) != 40 || flags["rst"].(float64) != 1 {
		t.Fatalf("tcp_flags=%v", flags)
	}
	sensors := data["sensors"].([]any)
	if len(sensors) != 1 {
		t.Fatalf("sensors=%v", sensors)
	}
	s0 := sensors[0].(map[string]any)
	if s0["sensor_id"] != "core_switch_mirror" || s0["activity"] != "stale" {
		t.Fatalf("sensor=%v", s0)
	}
	if s0["activity"] == "online" {
		t.Fatal("must not report online")
	}
}

func TestStatsOverviewRejectsBadPeriod(t *testing.T) {
	r, authSvc := topologyStatsRouter(t, &topoStore{}, &statsStore{})
	token := registerSession(t, authSvc)
	req := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/stats/overview?period=nope", nil), token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d", w.Code)
	}
}

func TestStatsTimeseriesEndpoint(t *testing.T) {
	r, authSvc := topologyStatsRouter(t, &topoStore{}, &statsStore{})
	token := registerSession(t, authSvc)
	req := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/stats/timeseries?period=1h", nil), token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	data := body["data"].(map[string]any)
	if data["period"] != "1h" || data["bucket"] != "1m" || data["timezone"] != "UTC" {
		t.Fatalf("%v", data)
	}
	points := data["points"].([]any)
	if len(points) != 60 {
		t.Fatalf("points=%d", len(points))
	}
	p0 := points[0].(map[string]any)
	for _, key := range []string{"t", "flows", "packets", "bytes"} {
		if _, ok := p0[key]; !ok {
			t.Fatalf("missing point field %s", key)
		}
	}
}

func TestStatsTimeseriesRejectsBadPeriod(t *testing.T) {
	r, authSvc := topologyStatsRouter(t, &topoStore{}, &statsStore{})
	token := registerSession(t, authSvc)
	req := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/stats/timeseries?period=24h", nil), token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d", w.Code)
	}
}
