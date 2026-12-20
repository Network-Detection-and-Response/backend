package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os/exec"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/Network-Detection-and-Response/backend/internal/testdb"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestIncidentOutboxAtomicAndFlowUnique(t *testing.T) {
	if _, err := exec.LookPath("goose"); err != nil {
		t.Skip("goose CLI not installed")
	}

	ctx := context.Background()
	dbURL := testDatabaseURL(t)
	pool, err := postgres.Connect(ctx, dbURL)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer pool.Close()
	defer testdb.Hold(t, pool)()

	runGoose(t, dbURL, "up")
	store := postgres.NewStore(pool)

	now := time.Now().UTC().Truncate(time.Millisecond)
	batchID := uuid.New()
	flowID := uuid.New()
	srcIP := netip.MustParseAddr("203.0.113.10")
	dstIP := netip.MustParseAddr("203.0.113.20")

	err = store.WithinTx(ctx, func(tx pgx.Tx) error {
		return store.InsertFlows(ctx, tx, []domain.Flow{{
			ID: flowID, BatchID: batchID, SensorID: "outbox-it", OrganizationID: domain.LegacyOrganizationID, ObservedAt: now,
			SrcIP: srcIP, DstIP: dstIP, SrcPort: 1234, DstPort: 80, Protocol: "TCP",
			DurationMs: 1, TotalPackets: 1, TotalBytes: 1,
		}})
	})
	if err != nil {
		t.Fatalf("InsertFlows: %v", err)
	}

	incID := uuid.New()
	inc := domain.Incident{
		ID: incID, FlowID: &flowID, OrganizationID: domain.LegacyOrganizationID, CreatedAt: now,
		SrcIP: srcIP, DstIP: dstIP,
		AttackClass: domain.AttackDDoS, Severity: domain.SeverityHigh, Status: domain.StatusOpen,
		MLConfidence: 0.91, AgentVerdict: "test", RecommendedAction: "check",
		ContextSummary: json.RawMessage(`{}`),
	}

	err = store.WithinTx(ctx, func(tx pgx.Tx) error {
		if err := store.InsertIncident(ctx, tx, inc); err != nil {
			return err
		}
		_, err := store.InsertIncidentCreatedOutbox(ctx, tx, inc)
		return err
	})
	if err != nil {
		t.Fatalf("atomic insert: %v", err)
	}

	got, err := store.GetOutboxByIncidentAndType(ctx, incID, domain.OutboxEventIncidentCreated)
	if err != nil {
		t.Fatalf("GetOutbox: %v", err)
	}
	if got.Status != domain.OutboxStatusPending || got.EventType != domain.OutboxEventIncidentCreated {
		t.Fatalf("unexpected outbox: %+v", got)
	}
	n, err := store.CountOutboxByIncidentID(ctx, incID)
	if err != nil || n != 1 {
		t.Fatalf("count=%d err=%v", n, err)
	}

	// Duplicate outbox event for same incident+type.
	err = store.WithinTx(ctx, func(tx pgx.Tx) error {
		_, err := store.InsertIncidentCreatedOutbox(ctx, tx, inc)
		return err
	})
	if !errors.Is(err, postgres.ErrOutboxEventDuplicate) {
		t.Fatalf("expected ErrOutboxEventDuplicate, got %v", err)
	}

	// Partial UNIQUE on flow_id: second incident for same flow must fail cleanly.
	dup := domain.Incident{
		ID: uuid.New(), FlowID: &flowID, OrganizationID: domain.LegacyOrganizationID, CreatedAt: now.Add(time.Second),
		SrcIP: srcIP, DstIP: dstIP,
		AttackClass: domain.AttackDDoS, Severity: domain.SeverityCritical, Status: domain.StatusOpen,
		MLConfidence: 0.99, AgentVerdict: "dup", RecommendedAction: "check",
		ContextSummary: json.RawMessage(`{}`),
	}
	err = store.InsertIncident(ctx, nil, dup)
	if !errors.Is(err, postgres.ErrIncidentFlowDuplicate) {
		t.Fatalf("expected ErrIncidentFlowDuplicate, got %v", err)
	}

	// Outbox failure rolls back incident.
	flow2 := uuid.New()
	err = store.WithinTx(ctx, func(tx pgx.Tx) error {
		return store.InsertFlows(ctx, tx, []domain.Flow{{
			ID: flow2, BatchID: batchID, SensorID: "outbox-it", OrganizationID: domain.LegacyOrganizationID, ObservedAt: now,
			SrcIP: srcIP, DstIP: dstIP, SrcPort: 2222, DstPort: 443, Protocol: "TCP",
			DurationMs: 1, TotalPackets: 1, TotalBytes: 1,
		}})
	})
	if err != nil {
		t.Fatalf("InsertFlows2: %v", err)
	}
	rollbackID := uuid.New()
	rollbackInc := domain.Incident{
		ID: rollbackID, FlowID: &flow2, OrganizationID: domain.LegacyOrganizationID, CreatedAt: now,
		SrcIP: srcIP, DstIP: dstIP,
		AttackClass: domain.AttackPortScan, Severity: domain.SeverityMedium, Status: domain.StatusOpen,
		MLConfidence: 0.7, AgentVerdict: "rollback", RecommendedAction: "check",
		ContextSummary: json.RawMessage(`{}`),
	}
	err = store.WithinTx(ctx, func(tx pgx.Tx) error {
		if err := store.InsertIncident(ctx, tx, rollbackInc); err != nil {
			return err
		}
		return errors.New("forced outbox failure")
	})
	if err == nil {
		t.Fatal("expected forced failure")
	}
	_, err = store.GetIncidentByID(ctx, rollbackID)
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("incident must be rolled back, err=%v", err)
	}
	n, err = store.CountOutboxByIncidentID(ctx, rollbackID)
	if err != nil || n != 0 {
		t.Fatalf("outbox after rollback count=%d err=%v", n, err)
	}
}
