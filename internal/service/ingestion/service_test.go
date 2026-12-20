package ingestion

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/agent"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/integrations/ml"
	"github.com/Network-Detection-and-Response/backend/internal/realtime"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var testOrgID = uuid.MustParse("00000000-0000-4000-8000-000000000099")

func withTestOrg(job BatchJob) BatchJob {
	if job.OrganizationID == uuid.Nil {
		job.OrganizationID = testOrgID
	}
	for i := range job.Flows {
		if job.Flows[i].OrganizationID == uuid.Nil {
			job.Flows[i].OrganizationID = job.OrganizationID
		}
	}
	return job
}

type mockStore struct {
	failInsert      bool
	failIncident    bool
	failOutbox      bool
	idempotentFlows bool
	flows           []domain.Flow
	nodes           []domain.Node
	edges           []domain.Edge
	incidents       []domain.Incident
	outbox          []domain.IncidentNotificationOutbox
	schedules       []domain.WhitelistSchedule
	insertFlowCalls int
	insertIncCalls  int
	insertOutCalls  int
}

func (m *mockStore) WithinTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	flows := append([]domain.Flow(nil), m.flows...)
	nodes := append([]domain.Node(nil), m.nodes...)
	edges := append([]domain.Edge(nil), m.edges...)
	incidents := append([]domain.Incident(nil), m.incidents...)
	outbox := append([]domain.IncidentNotificationOutbox(nil), m.outbox...)
	if err := fn(nil); err != nil {
		m.flows = flows
		m.nodes = nodes
		m.edges = edges
		m.incidents = incidents
		m.outbox = outbox
		return err
	}
	return nil
}

func (m *mockStore) InsertFlows(ctx context.Context, tx pgx.Tx, flows []domain.Flow) error {
	m.insertFlowCalls++
	if m.failInsert {
		return errors.New("insert failed")
	}
	if m.idempotentFlows {
		existing := make(map[uuid.UUID]struct{}, len(m.flows))
		for _, f := range m.flows {
			existing[f.ID] = struct{}{}
		}
		for _, f := range flows {
			if _, ok := existing[f.ID]; ok {
				continue
			}
			m.flows = append(m.flows, f)
			existing[f.ID] = struct{}{}
		}
		return nil
	}
	m.flows = append(m.flows, flows...)
	return nil
}

func (m *mockStore) UpsertNode(ctx context.Context, tx pgx.Tx, node domain.Node) error {
	m.nodes = append(m.nodes, node)
	return nil
}

func (m *mockStore) UpsertEdge(ctx context.Context, tx pgx.Tx, edge domain.Edge) error {
	m.edges = append(m.edges, edge)
	return nil
}

func (m *mockStore) ListEnabledWhitelistSchedules(ctx context.Context) ([]domain.WhitelistSchedule, error) {
	return m.schedules, nil
}

func (m *mockStore) CountRecentFlowsBySrcIP(ctx context.Context, srcIP netip.Addr, since time.Time) (int64, error) {
	return 1, nil
}

func (m *mockStore) HasIncidentForFlowID(ctx context.Context, flowID uuid.UUID) (bool, error) {
	for _, inc := range m.incidents {
		if inc.FlowID != nil && *inc.FlowID == flowID {
			return true, nil
		}
	}
	return false, nil
}

func (m *mockStore) InsertIncident(ctx context.Context, tx pgx.Tx, inc domain.Incident) error {
	m.insertIncCalls++
	if m.failIncident {
		return errors.New("incident insert failed")
	}
	m.incidents = append(m.incidents, inc)
	return nil
}

func (m *mockStore) InsertIncidentCreatedOutbox(ctx context.Context, tx pgx.Tx, inc domain.Incident) (domain.IncidentNotificationOutbox, error) {
	m.insertOutCalls++
	if m.failOutbox {
		return domain.IncidentNotificationOutbox{}, errors.New("outbox insert failed")
	}
	row := domain.IncidentNotificationOutbox{
		ID:         uuid.New(),
		IncidentID: inc.ID,
		EventType:  domain.OutboxEventIncidentCreated,
		Status:     domain.OutboxStatusPending,
	}
	m.outbox = append(m.outbox, row)
	return row, nil
}

type mockPredictor struct {
	configured bool
	preds      []ml.Prediction
	err        error
	calls      int
}

func (p *mockPredictor) Configured() bool { return p.configured }

func (p *mockPredictor) Predict(ctx context.Context, flows []domain.Flow) ([]ml.Prediction, error) {
	p.calls++
	if p.err != nil {
		return nil, p.err
	}
	return p.preds, nil
}

func TestServiceProcessBatchPersistsTopology(t *testing.T) {
	store := &mockStore{}
	svc := NewService(store, Options{})
	now := time.Date(2026, 10, 9, 14, 30, 0, 0, time.UTC)
	srcMAC := "00:1A:2B:3C:4D:5E"
	job := BatchJob{
		BatchID:    uuid.New(),
		SensorID:   "s1",
		ObservedAt: now,
		Flows: []domain.Flow{{
			ID: uuid.New(), BatchID: uuid.New(), SensorID: "s1", ObservedAt: now,
			SrcIP: netip.MustParseAddr("192.168.1.50"), SrcMAC: &srcMAC,
			DstIP: netip.MustParseAddr("10.0.0.5"), DstMAC: nil,
			SrcPort: 1, DstPort: 80, Protocol: "TCP",
			TotalPackets: 2, TotalBytes: 100,
		}},
	}
	job = withTestOrg(job)
	if err := svc.ProcessBatch(context.Background(), job); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if len(store.flows) != 1 {
		t.Fatalf("flows=%d", len(store.flows))
	}
	if len(store.nodes) != 2 {
		t.Fatalf("nodes=%d want 2 (mac + ip-only)", len(store.nodes))
	}
	if len(store.edges) != 1 {
		t.Fatalf("edges=%d", len(store.edges))
	}
	wantDstID := domain.MakeOrgNodeID(testOrgID, nil, netip.MustParseAddr("10.0.0.5"))
	foundIPOnly := false
	for _, n := range store.nodes {
		if n.ID == wantDstID {
			foundIPOnly = true
		}
	}
	if !foundIPOnly {
		t.Fatal("expected IP-based node id for null dst MAC")
	}
}

func TestServiceProcessBatchPropagatesDBError(t *testing.T) {
	store := &mockStore{failInsert: true}
	svc := NewService(store, Options{})
	err := svc.ProcessBatch(context.Background(), BatchJob{
		Flows: []domain.Flow{{
			ID: uuid.New(), SrcIP: netip.MustParseAddr("1.1.1.1"), DstIP: netip.MustParseAddr("2.2.2.2"),
			Protocol: "UDP", ObservedAt: time.Now().UTC(),
		}},
	})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestServiceMLFailureKeepsFlowsAndNoIncident(t *testing.T) {
	store := &mockStore{}
	pred := &mockPredictor{configured: true, err: errors.New("ml down")}
	svc := NewService(store, Options{
		Predictor:     pred,
		DecisionStore: store,
		Agent:         agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil),
	})
	flowID := uuid.New()
	job := BatchJob{
		BatchID: uuid.New(), SensorID: "s1", ObservedAt: time.Now().UTC(),
		Flows: []domain.Flow{{
			ID: flowID, SrcIP: netip.MustParseAddr("1.1.1.1"), DstIP: netip.MustParseAddr("2.2.2.2"),
			Protocol: "TCP", ObservedAt: time.Now().UTC(),
		}},
	}
	if err := svc.ProcessBatch(context.Background(), job); err != nil {
		t.Fatalf("ProcessBatch must succeed after persist: %v", err)
	}
	if len(store.flows) != 1 {
		t.Fatalf("flows must remain saved, got %d", len(store.flows))
	}
	if len(store.incidents) != 0 {
		t.Fatalf("must not fabricate incidents, got %d", len(store.incidents))
	}
	if svc.MLFailures() != 1 {
		t.Fatalf("mlFailures=%d", svc.MLFailures())
	}
}

func TestServiceCreatesIncidentFromML(t *testing.T) {
	store := &mockStore{}
	flowID := uuid.New()
	pred := &mockPredictor{
		configured: true,
		preds: []ml.Prediction{{
			FlowID: flowID,
			Probabilities: map[string]float64{
				"Normal": 0.20, "PortScan": 0.60, "DDoS": 0.10, "BruteForce": 0.10,
			},
		}},
	}
	svc := NewService(store, Options{
		Predictor:     pred,
		DecisionStore: store,
		Agent:         agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil),
	})
	job := BatchJob{
		BatchID: uuid.New(), SensorID: "s1", ObservedAt: time.Now().UTC(),
		Flows: []domain.Flow{{
			ID: flowID, SrcIP: netip.MustParseAddr("192.168.1.50"), DstIP: netip.MustParseAddr("10.0.0.5"),
			Protocol: "TCP", ObservedAt: time.Now().UTC(),
		}},
	}
	if err := svc.ProcessBatch(context.Background(), job); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if len(store.incidents) != 1 {
		t.Fatalf("incidents=%d", len(store.incidents))
	}
	if store.incidents[0].AttackClass != domain.AttackPortScan {
		t.Fatalf("class=%s", store.incidents[0].AttackClass)
	}
}

func TestServiceDBFailureDoesNotCallML(t *testing.T) {
	store := &mockStore{failInsert: true}
	pred := &mockPredictor{configured: true}
	svc := NewService(store, Options{
		Predictor:     pred,
		DecisionStore: store,
		Agent:         agent.New(agent.Config{AttackThreshold: 0.60}, nil),
	})
	err := svc.ProcessBatch(context.Background(), BatchJob{
		Flows: []domain.Flow{{
			ID: uuid.New(), SrcIP: netip.MustParseAddr("1.1.1.1"), DstIP: netip.MustParseAddr("2.2.2.2"),
			Protocol: "TCP", ObservedAt: time.Now().UTC(),
		}},
	})
	if err == nil {
		t.Fatal("expected persist error")
	}
	if pred.calls != 0 {
		t.Fatalf("ML must not run before successful persist, calls=%d", pred.calls)
	}
}

func TestServiceIncidentInsertFailureDoesNotFailBatchOrReplayFlows(t *testing.T) {
	store := &mockStore{failIncident: true}
	flowID := uuid.New()
	pred := &mockPredictor{
		configured: true,
		preds: []ml.Prediction{{
			FlowID: flowID,
			Probabilities: map[string]float64{
				"Normal": 0.20, "PortScan": 0.60, "DDoS": 0.10, "BruteForce": 0.10,
			},
		}},
	}
	svc := NewService(store, Options{
		Predictor:     pred,
		DecisionStore: store,
		Agent:         agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil),
	})
	job := BatchJob{
		BatchID: uuid.New(),
		Flows: []domain.Flow{{
			ID: flowID, SrcIP: netip.MustParseAddr("192.168.1.50"), DstIP: netip.MustParseAddr("10.0.0.5"),
			Protocol: "TCP", ObservedAt: time.Now().UTC(),
		}},
	}
	if err := svc.ProcessBatch(context.Background(), job); err != nil {
		t.Fatalf("incident failure must not fail ProcessBatch: %v", err)
	}
	if len(store.flows) != 1 {
		t.Fatalf("flows=%d", len(store.flows))
	}
	if store.insertFlowCalls != 1 {
		t.Fatalf("insertFlowCalls=%d want 1 (no retry of flows)", store.insertFlowCalls)
	}
	if svc.IncidentFailures() != 1 {
		t.Fatalf("incidentFails=%d", svc.IncidentFailures())
	}
}

func TestServiceReprocessDoesNotDuplicateIncidents(t *testing.T) {
	store := &mockStore{idempotentFlows: true}
	flowID := uuid.New()
	pred := &mockPredictor{
		configured: true,
		preds: []ml.Prediction{{
			FlowID: flowID,
			Probabilities: map[string]float64{
				"Normal": 0.20, "PortScan": 0.60, "DDoS": 0.10, "BruteForce": 0.10,
			},
		}},
	}
	svc := NewService(store, Options{
		Predictor:     pred,
		DecisionStore: store,
		Agent:         agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil),
	})
	job := BatchJob{
		BatchID: uuid.New(),
		Flows: []domain.Flow{{
			ID: flowID, SrcIP: netip.MustParseAddr("192.168.1.50"), DstIP: netip.MustParseAddr("10.0.0.5"),
			Protocol: "TCP", ObservedAt: time.Now().UTC(),
		}},
	}
	if err := svc.ProcessBatch(context.Background(), job); err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := svc.ProcessBatch(context.Background(), job); err != nil {
		t.Fatalf("second: %v", err)
	}
	if len(store.flows) != 1 {
		t.Fatalf("flows=%d", len(store.flows))
	}
	if len(store.incidents) != 1 {
		t.Fatalf("incidents=%d want 1 (no duplicates)", len(store.incidents))
	}
	if store.insertIncCalls != 1 {
		t.Fatalf("insertIncCalls=%d want 1", store.insertIncCalls)
	}
}

func TestServiceMLOutageDoesNotBlockNextBatch(t *testing.T) {
	store := &mockStore{}
	failing := &mockPredictor{configured: true, err: errors.New("ml down")}
	svc := NewService(store, Options{
		Predictor:     failing,
		DecisionStore: store,
		Agent:         agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil),
	})
	job1 := BatchJob{
		BatchID: uuid.New(),
		Flows: []domain.Flow{{
			ID: uuid.New(), SrcIP: netip.MustParseAddr("1.1.1.1"), DstIP: netip.MustParseAddr("2.2.2.2"),
			Protocol: "TCP", ObservedAt: time.Now().UTC(),
		}},
	}
	if err := svc.ProcessBatch(context.Background(), job1); err != nil {
		t.Fatalf("batch1: %v", err)
	}

	okFlow := uuid.New()
	svc.predictor = &mockPredictor{
		configured: true,
		preds: []ml.Prediction{{
			FlowID: okFlow,
			Probabilities: map[string]float64{
				"Normal": 0.20, "PortScan": 0.60, "DDoS": 0.10, "BruteForce": 0.10,
			},
		}},
	}
	job2 := BatchJob{
		BatchID: uuid.New(),
		Flows: []domain.Flow{{
			ID: okFlow, SrcIP: netip.MustParseAddr("3.3.3.3"), DstIP: netip.MustParseAddr("4.4.4.4"),
			Protocol: "TCP", ObservedAt: time.Now().UTC(),
		}},
	}
	if err := svc.ProcessBatch(context.Background(), job2); err != nil {
		t.Fatalf("batch2: %v", err)
	}
	if len(store.flows) != 2 {
		t.Fatalf("flows=%d", len(store.flows))
	}
	if len(store.incidents) != 1 {
		t.Fatalf("incidents=%d", len(store.incidents))
	}
}

type mockRealtime struct {
	events []realtime.Event
}

func (m *mockRealtime) PublishToOrg(orgID uuid.UUID, evt realtime.Event) {
	_ = orgID
	m.events = append(m.events, evt)
}

func TestServicePublishesRealtimeEvents(t *testing.T) {
	store := &mockStore{}
	rt := &mockRealtime{}
	flowID := uuid.New()
	pred := &mockPredictor{
		configured: true,
		preds: []ml.Prediction{{
			FlowID: flowID,
			Probabilities: map[string]float64{
				"Normal": 0.05, "PortScan": 0.80, "DDoS": 0.10, "BruteForce": 0.05,
			},
		}},
	}
	svc := NewService(store, Options{
		Predictor:     pred,
		DecisionStore: store,
		Agent:         agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil),
		Realtime:      rt,
	})
	job := BatchJob{
		BatchID: uuid.New(), SensorID: "s1", ObservedAt: time.Now().UTC(),
		Flows: []domain.Flow{{
			ID: flowID, SrcIP: netip.MustParseAddr("1.1.1.1"), DstIP: netip.MustParseAddr("2.2.2.2"),
			Protocol: "TCP", ObservedAt: time.Now().UTC(), TotalBytes: 50, TotalPackets: 3,
		}},
	}
	if err := svc.ProcessBatch(context.Background(), job); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}

	types := map[string]int{}
	for _, e := range rt.events {
		types[e.Type]++
	}
	if types[realtime.TypeFlowStats] != 1 || types[realtime.TypeTopologyUpdated] != 1 {
		t.Fatalf("batch events=%v", types)
	}
	if types[realtime.TypeIncidentAlert] != 1 {
		t.Fatalf("expected INCIDENT_ALERT, got %v events=%v", types, rt.events)
	}
}

func TestServiceNoRealtimeOnPersistFailure(t *testing.T) {
	store := &mockStore{failInsert: true}
	rt := &mockRealtime{}
	svc := NewService(store, Options{Realtime: rt})
	err := svc.ProcessBatch(context.Background(), BatchJob{
		BatchID: uuid.New(),
		Flows: []domain.Flow{{
			ID: uuid.New(), SrcIP: netip.MustParseAddr("1.1.1.1"), DstIP: netip.MustParseAddr("2.2.2.2"),
			Protocol: "UDP", ObservedAt: time.Now().UTC(),
		}},
	})
	if err == nil {
		t.Fatal("expected persist error")
	}
	if len(rt.events) != 0 {
		t.Fatalf("must not publish WS events before successful persist, got %d", len(rt.events))
	}
}

func TestServiceNoIncidentAlertWhenInsertFails(t *testing.T) {
	store := &mockStore{failIncident: true}
	rt := &mockRealtime{}
	flowID := uuid.New()
	pred := &mockPredictor{
		configured: true,
		preds: []ml.Prediction{{
			FlowID: flowID,
			Probabilities: map[string]float64{
				"Normal": 0.05, "PortScan": 0.80, "DDoS": 0.10, "BruteForce": 0.05,
			},
		}},
	}
	svc := NewService(store, Options{
		Predictor:     pred,
		DecisionStore: store,
		Agent:         agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil),
		Realtime:      rt,
	})
	if err := svc.ProcessBatch(context.Background(), BatchJob{
		BatchID: uuid.New(),
		Flows: []domain.Flow{{
			ID: flowID, SrcIP: netip.MustParseAddr("1.1.1.1"), DstIP: netip.MustParseAddr("2.2.2.2"),
			Protocol: "TCP", ObservedAt: time.Now().UTC(),
		}},
	}); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	for _, e := range rt.events {
		if e.Type == realtime.TypeIncidentAlert {
			t.Fatal("INCIDENT_ALERT must not be published when incident insert fails")
		}
	}
	if len(rt.events) != 2 {
		t.Fatalf("expected FLOW_STATS+TOPOLOGY_UPDATED only, got %d", len(rt.events))
	}
}

func attackPred(flowID uuid.UUID) *mockPredictor {
	return &mockPredictor{
		configured: true,
		preds: []ml.Prediction{{
			FlowID: flowID,
			Probabilities: map[string]float64{
				"Normal": 0.05, "PortScan": 0.80, "DDoS": 0.10, "BruteForce": 0.05,
			},
		}},
	}
}

func TestServiceCreatesIncidentWithPersonalOutbox(t *testing.T) {
	store := &mockStore{}
	flowID := uuid.New()
	svc := NewService(store, Options{
		Predictor:     attackPred(flowID),
		DecisionStore: store,
		Agent:         agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil),
	})
	if err := svc.ProcessBatch(context.Background(), BatchJob{
		BatchID: uuid.New(),
		Flows: []domain.Flow{{
			ID: flowID, SrcIP: netip.MustParseAddr("1.1.1.1"), DstIP: netip.MustParseAddr("2.2.2.2"),
			Protocol: "TCP", ObservedAt: time.Now().UTC(),
		}},
	}); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if len(store.incidents) != 1 || len(store.outbox) != 1 {
		t.Fatalf("incidents=%d outbox=%d", len(store.incidents), len(store.outbox))
	}
	if store.outbox[0].IncidentID != store.incidents[0].ID {
		t.Fatal("outbox incident_id mismatch")
	}
	if store.outbox[0].EventType != domain.OutboxEventIncidentCreated {
		t.Fatalf("event_type=%s", store.outbox[0].EventType)
	}
}

func TestServiceRollsBackIncidentWhenOutboxFails(t *testing.T) {
	store := &mockStore{failOutbox: true}
	rt := &mockRealtime{}
	flowID := uuid.New()
	svc := NewService(store, Options{
		Predictor:     attackPred(flowID),
		DecisionStore: store,
		Agent:         agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil),
		Realtime:      rt,
	})
	if err := svc.ProcessBatch(context.Background(), BatchJob{
		BatchID: uuid.New(),
		Flows: []domain.Flow{{
			ID: flowID, SrcIP: netip.MustParseAddr("1.1.1.1"), DstIP: netip.MustParseAddr("2.2.2.2"),
			Protocol: "TCP", ObservedAt: time.Now().UTC(),
		}},
	}); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if len(store.incidents) != 0 || len(store.outbox) != 0 {
		t.Fatalf("expected full rollback, incidents=%d outbox=%d", len(store.incidents), len(store.outbox))
	}
	if store.insertIncCalls != 1 || store.insertOutCalls != 1 {
		t.Fatalf("calls insertInc=%d insertOut=%d", store.insertIncCalls, store.insertOutCalls)
	}
	if svc.IncidentFailures() != 1 {
		t.Fatalf("incidentFails=%d, want 1", svc.IncidentFailures())
	}
	for _, e := range rt.events {
		if e.Type == realtime.TypeIncidentAlert {
			t.Fatal("must not publish INCIDENT_ALERT after outbox rollback")
		}
	}
}

func TestServiceNoOutboxForFalsePositive(t *testing.T) {
	store := &mockStore{}
	flowID := uuid.New()
	src := netip.MustParseAddr("1.1.1.1")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	store.schedules = []domain.WhitelistSchedule{{
		ID: uuid.New(), Name: "maint", SrcIP: &src,
		StartTime:  time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC),
		EndTime:    time.Date(1970, 1, 1, 23, 59, 59, 0, time.UTC),
		DaysOfWeek: []int16{0, 1, 2, 3, 4, 5, 6},
		Enabled:    true,
	}}
	svc := NewService(store, Options{
		Predictor:     attackPred(flowID),
		DecisionStore: store,
		Agent:         agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil),
	})
	if err := svc.ProcessBatch(context.Background(), BatchJob{
		BatchID: uuid.New(),
		Flows: []domain.Flow{{
			ID: flowID, SrcIP: src, DstIP: netip.MustParseAddr("2.2.2.2"),
			Protocol: "TCP", ObservedAt: now,
		}},
	}); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if len(store.incidents) != 1 {
		t.Fatalf("expected FP incident, got %d", len(store.incidents))
	}
	if store.incidents[0].Status != domain.StatusFalsePositive {
		t.Fatalf("status=%s", store.incidents[0].Status)
	}
	if len(store.outbox) != 0 || store.insertOutCalls != 0 {
		t.Fatalf("FALSE_POSITIVE must not write personal outbox, outbox=%d calls=%d",
			len(store.outbox), store.insertOutCalls)
	}
}

func TestServiceSkipsOutboxOnDuplicateFlow(t *testing.T) {
	flowID := uuid.New()
	existing := domain.Incident{ID: uuid.New(), FlowID: &flowID, Status: domain.StatusOpen}
	store := &mockStore{incidents: []domain.Incident{existing}}
	svc := NewService(store, Options{
		Predictor:     attackPred(flowID),
		DecisionStore: store,
		Agent:         agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil),
	})
	if err := svc.ProcessBatch(context.Background(), BatchJob{
		BatchID: uuid.New(),
		Flows: []domain.Flow{{
			ID: flowID, SrcIP: netip.MustParseAddr("1.1.1.1"), DstIP: netip.MustParseAddr("2.2.2.2"),
			Protocol: "TCP", ObservedAt: time.Now().UTC(),
		}},
	}); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if len(store.incidents) != 1 || store.insertIncCalls != 0 || store.insertOutCalls != 0 {
		t.Fatalf("duplicate flow must skip insert, incidents=%d incCalls=%d outCalls=%d",
			len(store.incidents), store.insertIncCalls, store.insertOutCalls)
	}
}

func TestAggregateTopologySkipsUnspecifiedAddrs(t *testing.T) {
	store := &mockStore{}
	svc := NewService(store, Options{})
	now := time.Now().UTC()
	if err := svc.ProcessBatch(context.Background(), withTestOrg(BatchJob{
		BatchID: uuid.New(), SensorID: "s1", ObservedAt: now,
		Flows: []domain.Flow{{
			ID: uuid.New(), BatchID: uuid.New(), SensorID: "s1", ObservedAt: now,
			SrcIP: netip.MustParseAddr("0.0.0.0"), DstIP: netip.MustParseAddr("10.0.0.1"),
			Protocol: "UDP", TotalPackets: 1, TotalBytes: 40,
		}},
	})); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if len(store.flows) != 1 {
		t.Fatalf("flow must still persist, got %d", len(store.flows))
	}
	wantNodeID := domain.MakeOrgNodeID(testOrgID, nil, netip.MustParseAddr("10.0.0.1"))
	if len(store.nodes) != 1 || store.nodes[0].ID != wantNodeID {
		t.Fatalf("nodes=%v", store.nodes)
	}
	if len(store.edges) != 0 {
		t.Fatalf("edge requires both usable endpoints, got %d", len(store.edges))
	}
}

func TestAggregateTopologyManyFlowsSameIPs(t *testing.T) {
	store := &mockStore{}
	svc := NewService(store, Options{})
	now := time.Now().UTC()
	flows := make([]domain.Flow, 0, 50)
	src := netip.MustParseAddr("10.20.0.1")
	dst := netip.MustParseAddr("10.30.0.1")
	for i := 0; i < 50; i++ {
		flows = append(flows, domain.Flow{
			ID: uuid.New(), BatchID: uuid.New(), SensorID: "s1", ObservedAt: now,
			SrcIP: src, DstIP: dst, Protocol: "TCP", TotalPackets: 1, TotalBytes: 100,
		})
	}
	if err := svc.ProcessBatch(context.Background(), BatchJob{
		BatchID: uuid.New(), SensorID: "s1", ObservedAt: now, Flows: flows,
	}); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if len(store.nodes) != 2 {
		t.Fatalf("nodes=%d want 2 for repeated identical IPs", len(store.nodes))
	}
	if len(store.edges) != 1 {
		t.Fatalf("edges=%d want 1 aggregated", len(store.edges))
	}
	if store.edges[0].TotalBytes != 5000 {
		t.Fatalf("bytes=%d", store.edges[0].TotalBytes)
	}
}

func TestAggregateTopologyManyUniqueIPs(t *testing.T) {
	store := &mockStore{}
	svc := NewService(store, Options{})
	now := time.Now().UTC()
	flows := make([]domain.Flow, 0, 100)
	for i := 0; i < 100; i++ {
		src := netip.AddrFrom4([4]byte{10, 20, byte(i / 256), byte(i % 256)})
		dst := netip.AddrFrom4([4]byte{10, 30, byte(i / 256), byte(i % 256)})
		flows = append(flows, domain.Flow{
			ID: uuid.New(), BatchID: uuid.New(), SensorID: "s1", ObservedAt: now,
			SrcIP: src, DstIP: dst, Protocol: "TCP", TotalPackets: 1, TotalBytes: 64,
		})
	}
	if err := svc.ProcessBatch(context.Background(), BatchJob{
		BatchID: uuid.New(), SensorID: "s1", ObservedAt: now, Flows: flows,
	}); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if len(store.nodes) != 200 {
		t.Fatalf("nodes=%d want 200 unique endpoints", len(store.nodes))
	}
	if len(store.edges) != 100 {
		t.Fatalf("edges=%d want 100", len(store.edges))
	}
}
