package postgres_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/Network-Detection-and-Response/backend/internal/service/telegramsend"
	tgbot "github.com/Network-Detection-and-Response/backend/internal/telegram"
	"github.com/google/uuid"
)

func setupSendStore(t *testing.T) (*postgres.Store, context.Context) {
	t.Helper()
	store, ctx := setupFanoutStore(t)
	cancelOpenDeliveries(t, ctx, store, uuid.Nil)
	return store, ctx
}

func cancelOpenDeliveries(t *testing.T, ctx context.Context, store *postgres.Store, keepID uuid.UUID) {
	t.Helper()
	q := `
UPDATE telegram_notification_deliveries
SET status = $1,
    locked_at = NULL,
    updated_at = $2,
    last_error = COALESCE(last_error, $3)
WHERE status = ANY($4::text[])`
	args := []any{
		domain.DeliveryStatusCancelled,
		time.Now().UTC(),
		"cancelled: send integration test isolation",
		[]string{domain.DeliveryStatusPending, domain.DeliveryStatusRetry, domain.DeliveryStatusSending},
	}
	if keepID != uuid.Nil {
		q += ` AND id <> $5`
		args = append(args, keepID)
	}
	if _, err := store.Pool().Exec(ctx, q, args...); err != nil {
		t.Fatalf("cancel open deliveries: %v", err)
	}
}

func deliveryForUser(t *testing.T, ctx context.Context, store *postgres.Store, incidentID, userID uuid.UUID) domain.TelegramNotificationDelivery {
	t.Helper()
	dels, err := store.ListTelegramDeliveriesByIncident(ctx, incidentID)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dels {
		if d.UserID == userID {
			return d
		}
	}
	t.Fatalf("delivery for user %s incident %s not found", userID, incidentID)
	return domain.TelegramNotificationDelivery{}
}

func TestPersonalSendHappyPath(t *testing.T) {
	store, ctx := setupSendStore(t)
	suffix := uuid.NewString()[:8]
	user := createFanoutUser(t, ctx, store, "send_ok_"+suffix, true)
	chatID := uniqueTGID()
	linkUser(t, ctx, store, user.ID, uniqueTGID(), chatID)
	setSettings(t, ctx, store, user.ID, true, domain.SeverityHigh)

	inc, _ := insertIncidentWithOutbox(t, ctx, store, domain.SeverityCritical, domain.StatusOpen)
	_ = fanoutIncident(t, ctx, store, inc.ID)
	target := deliveryForUser(t, ctx, store, inc.ID, user.ID)
	cancelOpenDeliveries(t, ctx, store, target.ID)

	var gotChat int64
	var gotText string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/sendMessage") {
			http.NotFound(w, r)
			return
		}
		var body struct {
			ChatID int64  `json:"chat_id"`
			Text   string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotChat = body.ChatID
		gotText = body.Text
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "result": map[string]any{"message_id": 4242},
		})
	}))
	defer srv.Close()

	api := tgbot.NewAPI(srv.URL, "test-token", 2*time.Second)
	w := telegramsend.NewWorker(store, api, nil, telegramsend.Config{
		Enabled: true, BatchSize: 5, MaxAttempts: 8, RetryBaseDelay: time.Millisecond, StaleLockAfter: time.Minute,
	})
	n, err := w.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("expected processed=1, got %d", n)
	}
	if gotChat != chatID {
		t.Fatalf("chat_id=%d want %d", gotChat, chatID)
	}
	if !strings.Contains(gotText, "обнаружен инцидент") {
		t.Fatalf("unexpected text: %s", gotText)
	}

	got, err := store.GetTelegramDeliveryByID(ctx, target.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != domain.DeliveryStatusSent {
		t.Fatalf("status=%s want sent", got.Status)
	}
	if got.TelegramMessageID == nil || *got.TelegramMessageID != 4242 {
		t.Fatalf("message id = %v", got.TelegramMessageID)
	}
}

func TestPersonalSendCancelsWhenUnlinkedWithoutTelegramCall(t *testing.T) {
	store, ctx := setupSendStore(t)
	suffix := uuid.NewString()[:8]
	user := createFanoutUser(t, ctx, store, "send_unl_"+suffix, true)
	chatID := uniqueTGID()
	linkUser(t, ctx, store, user.ID, uniqueTGID(), chatID)
	setSettings(t, ctx, store, user.ID, true, domain.SeverityHigh)
	inc, _ := insertIncidentWithOutbox(t, ctx, store, domain.SeverityCritical, domain.StatusOpen)
	_ = fanoutIncident(t, ctx, store, inc.ID)
	target := deliveryForUser(t, ctx, store, inc.ID, user.ID)
	cancelOpenDeliveries(t, ctx, store, target.ID)

	if _, err := store.DeleteTelegramLinkByUserID(ctx, user.ID); err != nil {
		t.Fatal(err)
	}

	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 1}})
	}))
	defer srv.Close()

	api := tgbot.NewAPI(srv.URL, "tok", 2*time.Second)
	w := telegramsend.NewWorker(store, api, nil, telegramsend.Config{
		Enabled: true, BatchSize: 5, MaxAttempts: 8, RetryBaseDelay: time.Millisecond,
	})
	if _, err := w.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("telegram must not be called after unlink, calls=%d", calls)
	}
	got, err := store.GetTelegramDeliveryByID(ctx, target.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != domain.DeliveryStatusCancelled {
		t.Fatalf("status=%s want cancelled", got.Status)
	}
}

func TestPersonalSend403MarksUnreachableAndDead(t *testing.T) {
	store, ctx := setupSendStore(t)
	suffix := uuid.NewString()[:8]
	user := createFanoutUser(t, ctx, store, "send_403_"+suffix, true)
	chatID := uniqueTGID()
	linkUser(t, ctx, store, user.ID, uniqueTGID(), chatID)
	setSettings(t, ctx, store, user.ID, true, domain.SeverityHigh)
	inc, _ := insertIncidentWithOutbox(t, ctx, store, domain.SeverityCritical, domain.StatusOpen)
	_ = fanoutIncident(t, ctx, store, inc.ID)
	target := deliveryForUser(t, ctx, store, inc.ID, user.ID)
	cancelOpenDeliveries(t, ctx, store, target.ID)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": false, "error_code": 403, "description": "Forbidden: bot was blocked by the user",
		})
	}))
	defer srv.Close()

	api := tgbot.NewAPI(srv.URL, "tok", 2*time.Second)
	w := telegramsend.NewWorker(store, api, nil, telegramsend.Config{
		Enabled: true, BatchSize: 5, MaxAttempts: 8, RetryBaseDelay: time.Millisecond,
	})
	if _, err := w.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetTelegramDeliveryByID(ctx, target.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != domain.DeliveryStatusDead {
		t.Fatalf("status=%s want dead", got.Status)
	}
	link, err := store.GetTelegramLinkByUserID(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if link.DeliveryBlockedAt == nil {
		t.Fatal("expected unreachable mark")
	}
}

func TestPersonalSendStaleSendingRecovery(t *testing.T) {
	store, ctx := setupSendStore(t)
	suffix := uuid.NewString()[:8]
	user := createFanoutUser(t, ctx, store, "send_stale_"+suffix, true)
	chatID := uniqueTGID()
	linkUser(t, ctx, store, user.ID, uniqueTGID(), chatID)
	setSettings(t, ctx, store, user.ID, true, domain.SeverityHigh)
	inc, _ := insertIncidentWithOutbox(t, ctx, store, domain.SeverityCritical, domain.StatusOpen)
	_ = fanoutIncident(t, ctx, store, inc.ID)
	d := deliveryForUser(t, ctx, store, inc.ID, user.ID)
	cancelOpenDeliveries(t, ctx, store, d.ID)
	stale := time.Now().UTC().Add(-10 * time.Minute)
	_, err := store.Pool().Exec(ctx, `
UPDATE telegram_notification_deliveries
SET status = $2, locked_at = $3, updated_at = $3
WHERE id = $1`, d.ID, domain.DeliveryStatusSending, stale)
	if err != nil {
		t.Fatal(err)
	}

	n, err := store.RecoverStaleSendingDeliveries(ctx, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatalf("expected recover >=1, got %d", n)
	}
	got, err := store.GetTelegramDeliveryByID(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != domain.DeliveryStatusRetry {
		t.Fatalf("status=%s want retry", got.Status)
	}
	_ = user
	_ = chatID
}

func TestPersonalSendChatMismatchCancels(t *testing.T) {
	store, ctx := setupSendStore(t)
	suffix := uuid.NewString()[:8]
	user := createFanoutUser(t, ctx, store, "send_relink_"+suffix, true)
	oldChat := uniqueTGID()
	linkUser(t, ctx, store, user.ID, uniqueTGID(), oldChat)
	setSettings(t, ctx, store, user.ID, true, domain.SeverityHigh)
	inc, _ := insertIncidentWithOutbox(t, ctx, store, domain.SeverityCritical, domain.StatusOpen)
	_ = fanoutIncident(t, ctx, store, inc.ID)
	target := deliveryForUser(t, ctx, store, inc.ID, user.ID)
	cancelOpenDeliveries(t, ctx, store, target.ID)

	newChat := uniqueTGID()
	_, err := store.Pool().Exec(ctx, `
UPDATE user_telegram_links SET telegram_chat_id = $2, updated_at = $3 WHERE user_id = $1`,
		user.ID, newChat, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 1}})
	}))
	defer srv.Close()

	api := tgbot.NewAPI(srv.URL, "tok", 2*time.Second)
	w := telegramsend.NewWorker(store, api, nil, telegramsend.Config{
		Enabled: true, BatchSize: 5, RetryBaseDelay: time.Millisecond,
	})
	if _, err := w.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatal("must not send to stale chat snapshot")
	}
	got, err := store.GetTelegramDeliveryByID(ctx, target.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != domain.DeliveryStatusCancelled {
		t.Fatalf("status=%s want cancelled", got.Status)
	}
}
