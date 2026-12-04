package telegramsend_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/Network-Detection-and-Response/backend/internal/service/telegramsend"
	tgbot "github.com/Network-Detection-and-Response/backend/internal/telegram"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type memSendStore struct {
	mu         sync.Mutex
	queue      []domain.TelegramNotificationDelivery
	contexts   map[uuid.UUID]postgres.DeliverySendContext
	sent       map[uuid.UUID]int64
	cancelled  map[uuid.UUID]string
	retry      map[uuid.UUID]domain.TelegramNotificationDelivery
	dead       map[uuid.UUID]string
	unreach    map[uuid.UUID]string
	claimErr   error
	loadErr    error
}

func newMemSendStore() *memSendStore {
	return &memSendStore{
		contexts:  map[uuid.UUID]postgres.DeliverySendContext{},
		sent:      map[uuid.UUID]int64{},
		cancelled: map[uuid.UUID]string{},
		retry:     map[uuid.UUID]domain.TelegramNotificationDelivery{},
		dead:      map[uuid.UUID]string{},
		unreach:   map[uuid.UUID]string{},
	}
}

func (m *memSendStore) RecoverStaleSendingDeliveries(ctx context.Context, staleOlderThan time.Duration) (int64, error) {
	return 0, nil
}

func (m *memSendStore) ClaimNextTelegramDelivery(ctx context.Context) (domain.TelegramNotificationDelivery, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.claimErr != nil {
		return domain.TelegramNotificationDelivery{}, false, m.claimErr
	}
	if len(m.queue) == 0 {
		return domain.TelegramNotificationDelivery{}, false, nil
	}
	d := m.queue[0]
	m.queue = m.queue[1:]
	d.Status = domain.DeliveryStatusSending
	now := time.Now().UTC()
	d.LockedAt = &now
	return d, true, nil
}

func (m *memSendStore) LoadDeliverySendContext(ctx context.Context, deliveryID uuid.UUID) (postgres.DeliverySendContext, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return postgres.DeliverySendContext{}, m.loadErr
	}
	snap, ok := m.contexts[deliveryID]
	if !ok {
		return postgres.DeliverySendContext{}, pgx.ErrNoRows
	}
	snap.Delivery.Status = domain.DeliveryStatusSending
	return snap, nil
}

func (m *memSendStore) MarkTelegramDeliverySent(ctx context.Context, id uuid.UUID, messageID int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent[id] = messageID
	return true, nil
}

func (m *memSendStore) MarkTelegramDeliveryCancelled(ctx context.Context, id uuid.UUID, reason string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cancelled[id] = reason
	return true, nil
}

func (m *memSendStore) MarkTelegramDeliveryRetry(ctx context.Context, id uuid.UUID, attempts int, nextAttemptAt time.Time, lastError string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.retry[id] = domain.TelegramNotificationDelivery{
		ID: id, Attempts: attempts, NextAttemptAt: nextAttemptAt, Status: domain.DeliveryStatusRetry, LastError: &lastError,
	}
	return true, nil
}

func (m *memSendStore) MarkTelegramDeliveryDead(ctx context.Context, id uuid.UUID, attempts int, lastError string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dead[id] = lastError
	return true, nil
}

func (m *memSendStore) MarkTelegramLinkUnreachable(ctx context.Context, userID uuid.UUID, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unreach[userID] = reason
	return nil
}

type memSender struct {
	mu       sync.Mutex
	calls    int
	err      error
	messageID int64
	lastChat int64
	lastText string
}

func (s *memSender) SendMessageResult(ctx context.Context, chatID int64, text string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.lastChat = chatID
	s.lastText = text
	if s.err != nil {
		return 0, s.err
	}
	if s.messageID == 0 {
		return 99, nil
	}
	return s.messageID, nil
}

func baseSnap(d domain.TelegramNotificationDelivery) postgres.DeliverySendContext {
	link := &domain.UserTelegramLink{
		UserID:         d.UserID,
		TelegramChatID: d.ChatID,
	}
	return postgres.DeliverySendContext{
		Delivery: d,
		User:     domain.User{ID: d.UserID, IsActive: true},
		Link:     link,
		Settings: domain.UserNotificationSettings{UserID: d.UserID, TelegramEnabled: true, MinSeverity: domain.SeverityHigh},
		Incident: domain.Incident{
			ID:           d.IncidentID,
			Severity:     domain.SeverityCritical,
			Status:       domain.StatusOpen,
			AttackClass:  domain.AttackDDoS,
			MLConfidence: 0.91,
		},
	}
}

func TestWorkerDisabled(t *testing.T) {
	w := telegramsend.NewWorker(newMemSendStore(), &memSender{}, nil, telegramsend.Config{Enabled: false})
	w.Start(context.Background())
	processed, err := w.RunOnce(context.Background())
	if err != nil || processed != 0 {
		t.Fatalf("disabled worker should no-op via Start; RunOnce still works: %d %v", processed, err)
	}
}

func TestWorkerSendsSuccessfully(t *testing.T) {
	store := newMemSendStore()
	d := domain.TelegramNotificationDelivery{
		ID: uuid.New(), IncidentID: uuid.New(), UserID: uuid.New(),
		ChatID: 42, Status: domain.DeliveryStatusPending, CreatedAt: time.Now().UTC(),
	}
	store.queue = append(store.queue, d)
	store.contexts[d.ID] = baseSnap(d)
	sender := &memSender{messageID: 777}
	w := telegramsend.NewWorker(store, sender, nil, telegramsend.Config{
		Enabled: true, BatchSize: 5, MaxAttempts: 8, RetryBaseDelay: time.Millisecond,
	})
	n, err := w.RunOnce(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("processed=%d err=%v", n, err)
	}
	if sender.calls != 1 || sender.lastChat != 42 {
		t.Fatalf("sender calls=%d chat=%d", sender.calls, sender.lastChat)
	}
	if store.sent[d.ID] != 777 {
		t.Fatalf("expected sent message id 777, got %d", store.sent[d.ID])
	}
	if !strings.Contains(sender.lastText, "NDR") {
		t.Fatalf("message text missing NDR: %q", sender.lastText)
	}
}

func TestWorkerCancelsWhenUnlinkedWithoutTelegramCall(t *testing.T) {
	store := newMemSendStore()
	d := domain.TelegramNotificationDelivery{
		ID: uuid.New(), IncidentID: uuid.New(), UserID: uuid.New(),
		ChatID: 42, Status: domain.DeliveryStatusPending, CreatedAt: time.Now().UTC(),
	}
	store.queue = append(store.queue, d)
	snap := baseSnap(d)
	snap.Link = nil
	store.contexts[d.ID] = snap
	sender := &memSender{}
	w := telegramsend.NewWorker(store, sender, nil, telegramsend.Config{Enabled: true, BatchSize: 5})
	n, err := w.RunOnce(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("processed=%d err=%v", n, err)
	}
	if sender.calls != 0 {
		t.Fatal("must not call Telegram when unlinked")
	}
	if _, ok := store.cancelled[d.ID]; !ok {
		t.Fatal("expected cancelled")
	}
}

func TestWorkerRetriesOn429(t *testing.T) {
	store := newMemSendStore()
	d := domain.TelegramNotificationDelivery{
		ID: uuid.New(), IncidentID: uuid.New(), UserID: uuid.New(),
		ChatID: 42, Status: domain.DeliveryStatusPending, CreatedAt: time.Now().UTC(),
	}
	store.queue = append(store.queue, d)
	store.contexts[d.ID] = baseSnap(d)
	sender := &memSender{err: &tgbot.APIError{Code: 429, RetryAfter: 3 * time.Second, Description: "too many requests"}}
	w := telegramsend.NewWorker(store, sender, nil, telegramsend.Config{
		Enabled: true, BatchSize: 5, RetryBaseDelay: time.Millisecond, MaxAttempts: 8,
	})
	n, err := w.RunOnce(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("processed=%d err=%v", n, err)
	}
	r, ok := store.retry[d.ID]
	if !ok {
		t.Fatal("expected retry")
	}
	if r.Attempts != 1 {
		t.Fatalf("attempts=%d", r.Attempts)
	}
	if r.NextAttemptAt.Before(time.Now().UTC().Add(2 * time.Second)) {
		t.Fatalf("expected retry_after respected, next=%s", r.NextAttemptAt)
	}
}

func TestWorkerDeadOn403AndMarksUnreachable(t *testing.T) {
	store := newMemSendStore()
	d := domain.TelegramNotificationDelivery{
		ID: uuid.New(), IncidentID: uuid.New(), UserID: uuid.New(),
		ChatID: 42, Status: domain.DeliveryStatusPending, CreatedAt: time.Now().UTC(),
	}
	store.queue = append(store.queue, d)
	store.contexts[d.ID] = baseSnap(d)
	sender := &memSender{err: &tgbot.APIError{Code: 403, Permanent: true, Description: "bot blocked by user"}}
	w := telegramsend.NewWorker(store, sender, nil, telegramsend.Config{Enabled: true, BatchSize: 5})
	n, err := w.RunOnce(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("processed=%d err=%v", n, err)
	}
	if _, ok := store.dead[d.ID]; !ok {
		t.Fatal("expected dead")
	}
	if _, ok := store.unreach[d.UserID]; !ok {
		t.Fatal("expected link marked unreachable")
	}
}

func TestWorkerContinuesAfterClaimError(t *testing.T) {
	store := newMemSendStore()
	store.claimErr = errors.New("db blip")
	w := telegramsend.NewWorker(store, &memSender{}, nil, telegramsend.Config{Enabled: true, BatchSize: 2})
	_, err := w.RunOnce(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
}
