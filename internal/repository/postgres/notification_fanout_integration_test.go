package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/Network-Detection-and-Response/backend/internal/service/telegramfanout"
	"github.com/Network-Detection-and-Response/backend/internal/testdb"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func setupFanoutStore(t *testing.T) (*postgres.Store, context.Context) {
	t.Helper()
	if _, err := exec.LookPath("goose"); err != nil {
		t.Skip("goose CLI not installed")
	}
	ctx := context.Background()
	dbURL := testDatabaseURL(t)
	pool, err := postgres.Connect(ctx, dbURL)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(pool.Close)
	t.Cleanup(testdb.Hold(t, pool))
	runGoose(t, dbURL, "up")
	store := postgres.NewStore(pool)
	store.FanoutInterrupt = nil
	drainPendingOutbox(t, ctx, store)
	return store, ctx
}

// drainPendingOutbox processes leftover pending outbox rows from earlier tests on the shared DB.
func drainPendingOutbox(t *testing.T, ctx context.Context, store *postgres.Store) {
	t.Helper()
	for i := 0; i < 500; i++ {
		_, ok, err := store.FanoutNextOutboxEvent(ctx, "fanout-drain")
		if err != nil {
			t.Logf("drain outbox event error (continuing): %v", err)
			continue
		}
		if !ok {
			return
		}
	}
	t.Fatal("drainPendingOutbox: too many pending outbox rows")
}

func fanoutIncident(t *testing.T, ctx context.Context, store *postgres.Store, incidentID uuid.UUID) postgres.FanoutResult {
	t.Helper()
	for i := 0; i < 100; i++ {
		res, ok, err := store.FanoutNextOutboxEvent(ctx, "fanout-target")
		if err != nil {
			t.Fatalf("FanoutNextOutboxEvent: %v", err)
		}
		if !ok {
			t.Fatalf("outbox for incident %s not found", incidentID)
		}
		if res.IncidentID == incidentID {
			return res
		}
	}
	t.Fatalf("gave up waiting for incident %s", incidentID)
	return postgres.FanoutResult{}
}

func createFanoutUser(t *testing.T, ctx context.Context, store *postgres.Store, login string, active bool) domain.User {
	t.Helper()
	now := time.Now().UTC()
	u, err := store.CreateUser(ctx, domain.User{
		ID:           uuid.New(),
		Name:         "Fanout " + login,
		Nickname:     login,
		Login:        login,
		PasswordHash: "hash",
		IsActive:     active,
		CreatedAt:    now,
		UpdatedAt:    now,
	})
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", login, err)
	}
	_, err = store.Pool().Exec(ctx, `
INSERT INTO organization_memberships (id, organization_id, user_id, role, status, created_at, updated_at)
VALUES ($1, $2, $3, 'ANALYST', 'active', $4, $4)
ON CONFLICT (organization_id, user_id) DO NOTHING`,
		uuid.New(), domain.LegacyOrganizationID, u.ID, now)
	if err != nil {
		t.Fatalf("fanout membership(%s): %v", login, err)
	}
	return u
}

func uniqueTGID() int64 {
	// Random positive id so shared-DB re-runs do not collide on telegram_user_id UNIQUE.
	u := uuid.New()
	var n uint64
	for i := 0; i < 8; i++ {
		n = (n << 8) | uint64(u[i])
	}
	n &= 0x7fffffffffffffff
	if n == 0 {
		n = uint64(time.Now().UnixNano() & 0x7fffffffffffffff)
	}
	return int64(n)
}

func linkUser(t *testing.T, ctx context.Context, store *postgres.Store, userID uuid.UUID, tgUser, chatID int64) {
	t.Helper()
	now := time.Now().UTC()
	_, err := store.Pool().Exec(ctx, `
INSERT INTO user_telegram_links (id, user_id, telegram_user_id, telegram_chat_id, linked_at, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $5, $5)`,
		uuid.New(), userID, tgUser, chatID, now)
	if err != nil {
		t.Fatalf("link user: %v", err)
	}
}

func setSettings(t *testing.T, ctx context.Context, store *postgres.Store, userID uuid.UUID, enabled bool, minSev string) {
	t.Helper()
	now := time.Now().UTC()
	_, err := store.UpsertUserNotificationSettings(ctx, domain.UserNotificationSettings{
		UserID: userID, TelegramEnabled: enabled, MinSeverity: minSev, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("settings: %v", err)
	}
}

func insertIncidentWithOutbox(t *testing.T, ctx context.Context, store *postgres.Store, severity, status string) (domain.Incident, domain.IncidentNotificationOutbox) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	flowID := uuid.New()
	srcIP := netip.MustParseAddr("198.51.100.10")
	dstIP := netip.MustParseAddr("198.51.100.20")
	err := store.WithinTx(ctx, func(tx pgx.Tx) error {
		return store.InsertFlows(ctx, tx, []domain.Flow{{
			ID: flowID, BatchID: uuid.New(), SensorID: "fanout-it", OrganizationID: domain.LegacyOrganizationID, ObservedAt: now,
			SrcIP: srcIP, DstIP: dstIP, SrcPort: 1, DstPort: 80, Protocol: "TCP",
			DurationMs: 1, TotalPackets: 1, TotalBytes: 1,
		}})
	})
	if err != nil {
		t.Fatalf("InsertFlows: %v", err)
	}
	inc := domain.Incident{
		ID: uuid.New(), FlowID: &flowID, OrganizationID: domain.LegacyOrganizationID, CreatedAt: now,
		SrcIP: srcIP, DstIP: dstIP,
		AttackClass: domain.AttackDDoS, Severity: severity, Status: status,
		MLConfidence: 0.9, AgentVerdict: "fanout", RecommendedAction: "check",
		ContextSummary: json.RawMessage(`{}`),
	}
	var outbox domain.IncidentNotificationOutbox
	err = store.WithinTx(ctx, func(tx pgx.Tx) error {
		if err := store.InsertIncident(ctx, tx, inc); err != nil {
			return err
		}
		if !domain.ShouldEnqueuePersonalOutbox(status) {
			return nil
		}
		ob, err := store.InsertIncidentCreatedOutbox(ctx, tx, inc)
		outbox = ob
		return err
	})
	if err != nil {
		t.Fatalf("insert incident/outbox: %v", err)
	}
	return inc, outbox
}

func TestFanoutEligibilityScenarios(t *testing.T) {
	store, ctx := setupFanoutStore(t)
	suffix := uuid.NewString()[:8]

	eligibleChat := uniqueTGID()
	eligible := createFanoutUser(t, ctx, store, "fan_ok_"+suffix, true)
	linkUser(t, ctx, store, eligible.ID, uniqueTGID(), eligibleChat)
	setSettings(t, ctx, store, eligible.ID, true, domain.SeverityHigh)

	noLink := createFanoutUser(t, ctx, store, "fan_nolink_"+suffix, true)
	setSettings(t, ctx, store, noLink.ID, true, domain.SeverityLow)

	disabled := createFanoutUser(t, ctx, store, "fan_off_"+suffix, true)
	linkUser(t, ctx, store, disabled.ID, uniqueTGID(), uniqueTGID())
	setSettings(t, ctx, store, disabled.ID, false, domain.SeverityLow)

	below := createFanoutUser(t, ctx, store, "fan_below_"+suffix, true)
	linkUser(t, ctx, store, below.ID, uniqueTGID(), uniqueTGID())
	setSettings(t, ctx, store, below.ID, true, domain.SeverityCritical)

	onThreshold := createFanoutUser(t, ctx, store, "fan_thr_"+suffix, true)
	linkUser(t, ctx, store, onThreshold.ID, uniqueTGID(), uniqueTGID())
	setSettings(t, ctx, store, onThreshold.ID, true, domain.SeverityHigh)

	defaultsUser := createFanoutUser(t, ctx, store, "fan_def_"+suffix, true)
	linkUser(t, ctx, store, defaultsUser.ID, uniqueTGID(), uniqueTGID())
	// no settings row → defaults enabled + HIGH

	inactive := createFanoutUser(t, ctx, store, "fan_ina_"+suffix, false)
	linkUser(t, ctx, store, inactive.ID, uniqueTGID(), uniqueTGID())
	setSettings(t, ctx, store, inactive.ID, true, domain.SeverityLow)

	otherIsolation := createFanoutUser(t, ctx, store, "fan_iso_"+suffix, true)
	linkUser(t, ctx, store, otherIsolation.ID, uniqueTGID(), uniqueTGID())
	setSettings(t, ctx, store, otherIsolation.ID, true, domain.SeverityMedium)

	inc, _ := insertIncidentWithOutbox(t, ctx, store, domain.SeverityHigh, domain.StatusOpen)
	res := fanoutIncident(t, ctx, store, inc.ID)
	if res.IncidentID != inc.ID {
		t.Fatalf("incident mismatch")
	}

	deliveries, err := store.ListTelegramDeliveriesByIncident(ctx, inc.ID)
	if err != nil {
		t.Fatal(err)
	}
	byUser := map[uuid.UUID]domain.TelegramNotificationDelivery{}
	for _, d := range deliveries {
		byUser[d.UserID] = d
	}

	mustHave := []uuid.UUID{eligible.ID, onThreshold.ID, defaultsUser.ID, otherIsolation.ID}
	mustNot := []uuid.UUID{noLink.ID, disabled.ID, below.ID, inactive.ID}
	for _, id := range mustHave {
		d, ok := byUser[id]
		if !ok || d.Status != domain.DeliveryStatusPending {
			t.Fatalf("expected pending delivery for %s", id)
		}
	}
	for _, id := range mustNot {
		if _, ok := byUser[id]; ok {
			t.Fatalf("unexpected delivery for %s", id)
		}
	}
	if byUser[eligible.ID].ChatID != eligibleChat {
		t.Fatalf("chat snapshot mismatch: %d want %d", byUser[eligible.ID].ChatID, eligibleChat)
	}
	if byUser[otherIsolation.ID].ChatID == byUser[eligible.ID].ChatID {
		t.Fatal("users must not share chat snapshots")
	}
}

func TestFanoutFalsePositiveCreatesNoDelivery(t *testing.T) {
	store, ctx := setupFanoutStore(t)
	suffix := uuid.NewString()[:8]
	u := createFanoutUser(t, ctx, store, "fan_fp_"+suffix, true)
	linkUser(t, ctx, store, u.ID, uniqueTGID(), uniqueTGID())
	setSettings(t, ctx, store, u.ID, true, domain.SeverityLow)

	inc, outbox := insertIncidentWithOutbox(t, ctx, store, domain.SeverityCritical, domain.StatusFalsePositive)
	if outbox.ID != uuid.Nil {
		t.Fatal("FALSE_POSITIVE must not enqueue outbox")
	}
	// Manually enqueue to verify fan-out eligibility still skips FP.
	err := store.WithinTx(ctx, func(tx pgx.Tx) error {
		_, err := store.InsertIncidentCreatedOutbox(ctx, tx, inc)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = fanoutIncident(t, ctx, store, inc.ID)
	n, err := store.CountTelegramDeliveriesByIncident(ctx, inc.ID)
	if err != nil || n != 0 {
		t.Fatalf("FP must create 0 deliveries, got %d err=%v", n, err)
	}
}

func TestFanoutIdempotentAndConflictSafe(t *testing.T) {
	store, ctx := setupFanoutStore(t)
	suffix := uuid.NewString()[:8]
	u := createFanoutUser(t, ctx, store, "fan_idem_"+suffix, true)
	linkUser(t, ctx, store, u.ID, uniqueTGID(), uniqueTGID())
	setSettings(t, ctx, store, u.ID, true, domain.SeverityHigh)

	inc, outbox := insertIncidentWithOutbox(t, ctx, store, domain.SeverityCritical, domain.StatusOpen)
	res := fanoutIncident(t, ctx, store, inc.ID)
	if res.DeliveriesCreated < 1 {
		t.Fatalf("first fanout created=%d want >=1", res.DeliveriesCreated)
	}
	firstCount, err := store.CountTelegramDeliveriesByIncident(ctx, inc.ID)
	if err != nil || firstCount < 1 {
		t.Fatalf("deliveries=%d err=%v", firstCount, err)
	}
	userDeliveries, err := store.ListTelegramDeliveriesByUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	var forInc int
	for _, d := range userDeliveries {
		if d.IncidentID == inc.ID {
			forInc++
		}
	}
	if forInc != 1 {
		t.Fatalf("user must have exactly 1 delivery for incident, got %d", forInc)
	}

	// Re-run worker after success — no work / no duplicates for drained queue.
	_, ok, err := store.FanoutNextOutboxEvent(ctx, "w1")
	if err != nil || ok {
		t.Fatalf("second claim should find nothing: ok=%v err=%v", ok, err)
	}

	// Force re-process same outbox: ON CONFLICT DO NOTHING, count unchanged.
	if err := store.ResetOutboxToPending(ctx, outbox.ID); err != nil {
		t.Fatal(err)
	}
	res, ok, err = store.FanoutNextOutboxEvent(ctx, "w1")
	if err != nil || !ok {
		t.Fatalf("replay fanout: ok=%v err=%v", ok, err)
	}
	if res.DeliveriesCreated != 0 {
		t.Fatalf("replay must not create duplicates, created=%d", res.DeliveriesCreated)
	}
	n, _ := store.CountTelegramDeliveriesByIncident(ctx, inc.ID)
	if n != firstCount {
		t.Fatalf("after replay deliveries=%d want %d", n, firstCount)
	}

	ob, err := store.GetOutboxByID(ctx, outbox.ID)
	if err != nil || ob.Status != domain.OutboxStatusProcessed {
		t.Fatalf("outbox status=%s err=%v", ob.Status, err)
	}
}

func TestFanoutSkipLockedConcurrency(t *testing.T) {
	store, ctx := setupFanoutStore(t)
	suffix := uuid.NewString()[:8]
	u := createFanoutUser(t, ctx, store, "fan_race_"+suffix, true)
	linkUser(t, ctx, store, u.ID, uniqueTGID(), uniqueTGID())
	setSettings(t, ctx, store, u.ID, true, domain.SeverityHigh)

	const events = 8
	incidentIDs := make([]uuid.UUID, 0, events)
	for i := 0; i < events; i++ {
		inc, _ := insertIncidentWithOutbox(t, ctx, store, domain.SeverityCritical, domain.StatusOpen)
		incidentIDs = append(incidentIDs, inc.ID)
	}

	var processed atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(workerN int) {
			defer wg.Done()
			<-start
			local := postgres.NewStore(store.Pool())
			for {
				_, ok, err := local.FanoutNextOutboxEvent(ctx, fmt.Sprintf("race-%d", workerN))
				if err != nil {
					t.Errorf("worker %d: %v", workerN, err)
					return
				}
				if !ok {
					// SKIP LOCKED can hide rows still held by sibling workers.
					time.Sleep(5 * time.Millisecond)
					_, still, serr := local.FanoutNextOutboxEvent(ctx, fmt.Sprintf("race-%d", workerN))
					if serr != nil {
						t.Errorf("worker %d: %v", workerN, serr)
						return
					}
					if !still {
						return
					}
					processed.Add(1)
					continue
				}
				processed.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	// Sibling packages on the shared test DB may claim some rows; finish anything left.
	for i := 0; i < 50; i++ {
		_, ok, err := store.FanoutNextOutboxEvent(ctx, "race-finish")
		if err != nil {
			t.Fatalf("finish fanout: %v", err)
		}
		if !ok {
			break
		}
		processed.Add(1)
	}
	if processed.Load() < 1 {
		t.Fatal("concurrency workers processed no outbox events")
	}
	for _, id := range incidentIDs {
		deadline := time.Now().Add(2 * time.Second)
		var list []domain.TelegramNotificationDelivery
		var err error
		for {
			list, err = store.ListTelegramDeliveriesByIncident(ctx, id)
			if err == nil && len(list) >= 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("incident %s deliveries=%d err=%v", id, len(list), err)
			}
			time.Sleep(20 * time.Millisecond)
			_, _, _ = store.FanoutNextOutboxEvent(ctx, "race-wait")
		}
		seenUsers := map[uuid.UUID]int{}
		for _, d := range list {
			seenUsers[d.UserID]++
			if seenUsers[d.UserID] > 1 {
				t.Fatalf("duplicate delivery for user %s on incident %s", d.UserID, id)
			}
		}
		ob, err := store.GetOutboxByIncidentAndType(ctx, id, domain.OutboxEventIncidentCreated)
		if err != nil || ob.Status != domain.OutboxStatusProcessed {
			t.Fatalf("outbox for %s status=%v err=%v", id, ob.Status, err)
		}
	}
}

func TestFanoutRollbackKeepsOutboxPending(t *testing.T) {
	store, ctx := setupFanoutStore(t)
	suffix := uuid.NewString()[:8]
	u := createFanoutUser(t, ctx, store, "fan_rb_"+suffix, true)
	linkUser(t, ctx, store, u.ID, uniqueTGID(), uniqueTGID())
	setSettings(t, ctx, store, u.ID, true, domain.SeverityHigh)

	inc, outbox := insertIncidentWithOutbox(t, ctx, store, domain.SeverityCritical, domain.StatusOpen)
	store.FanoutInterrupt = func(ctx context.Context) error {
		return errors.New("forced mid-fanout failure")
	}
	_, ok, err := store.FanoutNextOutboxEvent(ctx, "rollback")
	store.FanoutInterrupt = nil
	if err == nil || ok {
		t.Fatalf("expected rollback error, ok=%v err=%v", ok, err)
	}

	ob, err := store.GetOutboxByID(ctx, outbox.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ob.Status != domain.OutboxStatusPending {
		t.Fatalf("after rollback status=%s want pending", ob.Status)
	}
	n, _ := store.CountTelegramDeliveriesByIncident(ctx, inc.ID)
	if n != 0 {
		t.Fatalf("rollback must not leave deliveries, got %d", n)
	}

	// Retry succeeds after hook removed.
	res := fanoutIncident(t, ctx, store, inc.ID)
	if res.DeliveriesCreated < 1 {
		t.Fatalf("retry after rollback created=%d", res.DeliveriesCreated)
	}
	list, err := store.ListTelegramDeliveriesByUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range list {
		if d.IncidentID == inc.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("expected delivery for user after successful retry")
	}
}

func TestFanoutWorkerContinuesAfterEventError(t *testing.T) {
	store, ctx := setupFanoutStore(t)
	suffix := uuid.NewString()[:8]
	u := createFanoutUser(t, ctx, store, "fan_cont_"+suffix, true)
	linkUser(t, ctx, store, u.ID, uniqueTGID(), uniqueTGID())
	setSettings(t, ctx, store, u.ID, true, domain.SeverityHigh)

	incFail, _ := insertIncidentWithOutbox(t, ctx, store, domain.SeverityCritical, domain.StatusOpen)
	incOK, _ := insertIncidentWithOutbox(t, ctx, store, domain.SeverityCritical, domain.StatusOpen)

	var once sync.Once
	store.FanoutInterrupt = func(ctx context.Context) error {
		var err error
		once.Do(func() { err = errors.New("transient") })
		return err
	}
	w := telegramfanout.NewWorker(store, nil, telegramfanout.Config{
		Enabled: true, BatchSize: 10, WorkerID: "continue-test",
	})
	processed, err := w.RunOnce(ctx)
	store.FanoutInterrupt = nil
	if err == nil {
		t.Fatal("expected at least one event error")
	}
	if processed < 1 {
		t.Fatalf("expected later events processed, got %d", processed)
	}
	nFail, _ := store.CountTelegramDeliveriesByIncident(ctx, incFail.ID)
	nOK, _ := store.CountTelegramDeliveriesByIncident(ctx, incOK.ID)
	if nFail+nOK < 1 {
		t.Fatalf("expected some deliveries after continue; fail=%d ok=%d", nFail, nOK)
	}
}

func TestCancelPendingOnDisableAndUnlink(t *testing.T) {
	store, ctx := setupFanoutStore(t)
	suffix := uuid.NewString()[:8]
	u1 := createFanoutUser(t, ctx, store, "fan_c1_"+suffix, true)
	u2 := createFanoutUser(t, ctx, store, "fan_c2_"+suffix, true)
	u2TG := uniqueTGID()
	u2ChatOld := uniqueTGID()
	u2ChatNew := uniqueTGID()
	linkUser(t, ctx, store, u1.ID, uniqueTGID(), uniqueTGID())
	linkUser(t, ctx, store, u2.ID, u2TG, u2ChatOld)
	setSettings(t, ctx, store, u1.ID, true, domain.SeverityLow)
	setSettings(t, ctx, store, u2.ID, true, domain.SeverityLow)

	inc, _ := insertIncidentWithOutbox(t, ctx, store, domain.SeverityHigh, domain.StatusOpen)
	_ = fanoutIncident(t, ctx, store, inc.ID)
	d1, err := store.ListTelegramDeliveriesByUser(ctx, u1.ID)
	if err != nil || len(d1) != 1 {
		t.Fatalf("u1 deliveries=%d err=%v", len(d1), err)
	}
	if err := store.SetTelegramDeliveryStatus(ctx, d1[0].ID, domain.DeliveryStatusSent); err != nil {
		t.Fatal(err)
	}

	inc2, _ := insertIncidentWithOutbox(t, ctx, store, domain.SeverityHigh, domain.StatusOpen)
	_ = fanoutIncident(t, ctx, store, inc2.ID)

	n, err := store.CancelPendingTelegramDeliveriesForUser(ctx, u1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("expected 1 cancellation for u1 pending, got %d", n)
	}
	u1d, _ := store.ListTelegramDeliveriesByUser(ctx, u1.ID)
	var sent, cancelled int
	for _, d := range u1d {
		switch d.Status {
		case domain.DeliveryStatusSent:
			sent++
		case domain.DeliveryStatusCancelled:
			cancelled++
		default:
			t.Fatalf("unexpected status %s", d.Status)
		}
	}
	if sent != 1 || cancelled != 1 {
		t.Fatalf("u1 sent=%d cancelled=%d", sent, cancelled)
	}
	u2d, _ := store.ListTelegramDeliveriesByUser(ctx, u2.ID)
	for _, d := range u2d {
		if d.Status != domain.DeliveryStatusPending {
			t.Fatalf("u2 delivery must stay pending, got %s", d.Status)
		}
	}

	// Unlink u2 cancels its pending; does not restore/delete history for u1.
	if _, err := store.DeleteTelegramLinkByUserID(ctx, u2.ID); err != nil {
		t.Fatal(err)
	}
	n, err = store.CancelPendingTelegramDeliveriesForUser(ctx, u2.ID)
	if err != nil || n < 1 {
		t.Fatalf("unlink cancel: n=%d err=%v", n, err)
	}
	u2d, _ = store.ListTelegramDeliveriesByUser(ctx, u2.ID)
	for _, d := range u2d {
		if d.Status != domain.DeliveryStatusCancelled {
			t.Fatalf("u2 after unlink status=%s", d.Status)
		}
	}

	// Relink u2 with new chat_id does not revive cancelled rows.
	linkUser(t, ctx, store, u2.ID, u2TG, u2ChatNew)
	u2d, _ = store.ListTelegramDeliveriesByUser(ctx, u2.ID)
	for _, d := range u2d {
		if d.Status == domain.DeliveryStatusPending {
			t.Fatal("relink must not restore cancelled deliveries")
		}
		if d.ChatID == u2ChatNew {
			t.Fatal("old cancelled rows must keep old chat snapshot")
		}
	}

	_ = inc
	_ = inc2
}
