package telegram_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appauth "github.com/Network-Detection-and-Response/backend/internal/auth"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	telegramsvc "github.com/Network-Detection-and-Response/backend/internal/service/telegram"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type memLinkStore struct {
	mu         sync.Mutex
	tokens     map[string]domain.TelegramLinkToken // key = string(hash)
	byID       map[uuid.UUID]string
	links      map[uuid.UUID]domain.UserTelegramLink // by user_id
	byTG       map[int64]uuid.UUID
	settings   map[uuid.UUID]domain.UserNotificationSettings
	deliveries map[uuid.UUID][]domain.TelegramNotificationDelivery // by user_id
	cancelled  int64
}

func newMemLinkStore() *memLinkStore {
	return &memLinkStore{
		tokens:     map[string]domain.TelegramLinkToken{},
		byID:       map[uuid.UUID]string{},
		links:      map[uuid.UUID]domain.UserTelegramLink{},
		byTG:       map[int64]uuid.UUID{},
		settings:   map[uuid.UUID]domain.UserNotificationSettings{},
		deliveries: map[uuid.UUID][]domain.TelegramNotificationDelivery{},
	}
}

func (m *memLinkStore) InvalidateUnusedTelegramLinkTokens(ctx context.Context, userID uuid.UUID, usedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, t := range m.tokens {
		if t.UserID == userID && t.UsedAt == nil {
			at := usedAt
			t.UsedAt = &at
			m.tokens[k] = t
		}
	}
	return nil
}

func (m *memLinkStore) CreateTelegramLinkToken(ctx context.Context, token domain.TelegramLinkToken) (domain.TelegramLinkToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := string(token.TokenHash)
	m.tokens[key] = token
	m.byID[token.ID] = key
	return token, nil
}

func (m *memLinkStore) GetTelegramLinkByUserID(ctx context.Context, userID uuid.UUID) (domain.UserTelegramLink, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	link, ok := m.links[userID]
	if !ok {
		return domain.UserTelegramLink{}, pgx.ErrNoRows
	}
	return link, nil
}

func (m *memLinkStore) DeleteTelegramLinkByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	link, ok := m.links[userID]
	if !ok {
		return 0, nil
	}
	delete(m.links, userID)
	delete(m.byTG, link.TelegramUserID)
	return 1, nil
}

func (m *memLinkStore) GetTelegramLinkByTelegramUserID(ctx context.Context, telegramUserID int64) (domain.UserTelegramLink, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	userID, ok := m.byTG[telegramUserID]
	if !ok {
		return domain.UserTelegramLink{}, pgx.ErrNoRows
	}
	return m.links[userID], nil
}

func (m *memLinkStore) DeleteTelegramLinkByTelegramUserID(ctx context.Context, telegramUserID int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	userID, ok := m.byTG[telegramUserID]
	if !ok {
		return 0, nil
	}
	delete(m.links, userID)
	delete(m.byTG, telegramUserID)
	return 1, nil
}

func (m *memLinkStore) GetUserNotificationSettings(ctx context.Context, userID uuid.UUID) (domain.UserNotificationSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.settings[userID]
	if !ok {
		return domain.UserNotificationSettings{}, pgx.ErrNoRows
	}
	return s, nil
}

func (m *memLinkStore) UpsertUserNotificationSettings(ctx context.Context, settings domain.UserNotificationSettings) (domain.UserNotificationSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.settings[settings.UserID]; ok {
		settings.CreatedAt = existing.CreatedAt
	}
	m.settings[settings.UserID] = settings
	return settings, nil
}

func (m *memLinkStore) CancelPendingTelegramDeliveriesForUser(ctx context.Context, userID uuid.UUID) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	list := m.deliveries[userID]
	for i := range list {
		if domain.IsDeliveryCancelable(list[i].Status) {
			list[i].Status = domain.DeliveryStatusCancelled
			n++
		}
	}
	m.deliveries[userID] = list
	m.cancelled += n
	return n, nil
}

func (m *memLinkStore) WithinTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return fn(nil)
}

func (m *memLinkStore) consume(
	ctx context.Context,
	_ pgx.Tx,
	tokenHash []byte,
	telegramUserID, telegramChatID int64,
	now time.Time,
) (domain.UserTelegramLink, error) {
	key := string(tokenHash)
	tok, ok := m.tokens[key]
	if !ok {
		return domain.UserTelegramLink{}, pgx.ErrNoRows
	}
	if tok.UsedAt != nil {
		return domain.UserTelegramLink{}, postgres.ErrTokenAlreadyUsed
	}
	if !now.Before(tok.ExpiresAt) {
		return domain.UserTelegramLink{}, postgres.ErrTokenExpired
	}

	if existing, ok := m.links[tok.UserID]; ok {
		if existing.TelegramUserID != telegramUserID {
			return domain.UserTelegramLink{}, postgres.ErrUserAlreadyLinked
		}
		existing.TelegramChatID = telegramChatID
		existing.UpdatedAt = now
		m.links[tok.UserID] = existing
		at := now
		tok.UsedAt = &at
		m.tokens[key] = tok
		return existing, nil
	}

	if owner, ok := m.byTG[telegramUserID]; ok && owner != tok.UserID {
		return domain.UserTelegramLink{}, postgres.ErrTelegramUserTaken
	}

	link := domain.UserTelegramLink{
		ID:             uuid.New(),
		UserID:         tok.UserID,
		TelegramUserID: telegramUserID,
		TelegramChatID: telegramChatID,
		LinkedAt:       now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	m.links[tok.UserID] = link
	m.byTG[telegramUserID] = tok.UserID
	at := now
	tok.UsedAt = &at
	m.tokens[key] = tok
	return link, nil
}

func newTestService(t *testing.T, store *memLinkStore) *telegramsvc.Service {
	t.Helper()
	svc := telegramsvc.NewService(store, "ndr_test_bot", 10*time.Minute)
	svc.Now = func() time.Time { return time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) }
	svc.ConsumeInTx = store.consume
	return svc
}

func TestCreateLinkTokenRequiresBotUsername(t *testing.T) {
	store := newMemLinkStore()
	svc := telegramsvc.NewService(store, "", 10*time.Minute)
	_, err := svc.CreateLinkToken(context.Background(), uuid.New())
	if !errors.Is(err, telegramsvc.ErrBotUsernameNotConfigured) {
		t.Fatalf("expected ErrBotUsernameNotConfigured, got %v", err)
	}
}

func TestCreateLinkTokenStoresHashOnly(t *testing.T) {
	store := newMemLinkStore()
	svc := newTestService(t, store)
	userID := uuid.New()

	raw := "raw-token-value-for-test-aaaaaaaa"
	hash := appauth.HashSessionToken(raw)
	svc.NewToken = func() (string, []byte, error) { return raw, hash, nil }

	result, err := svc.CreateLinkToken(context.Background(), userID)
	if err != nil {
		t.Fatalf("CreateLinkToken: %v", err)
	}
	if result.Token != raw {
		t.Fatalf("token mismatch")
	}
	if result.DeepLink != "https://t.me/ndr_test_bot?start="+raw {
		t.Fatalf("deep_link=%q", result.DeepLink)
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.tokens) != 1 {
		t.Fatalf("expected 1 token row, got %d", len(store.tokens))
	}
	for k, tok := range store.tokens {
		if k == raw || string(tok.TokenHash) == raw {
			t.Fatalf("raw token must not be stored")
		}
		if string(tok.TokenHash) != string(hash) {
			t.Fatalf("stored hash mismatch")
		}
	}
}

func TestCreateLinkTokenInvalidatesPrevious(t *testing.T) {
	store := newMemLinkStore()
	svc := newTestService(t, store)
	userID := uuid.New()

	firstRaw := "first-token-bbbbbbbbbbbbbbbbbbbbbbbbbb"
	secondRaw := "second-token-cccccccccccccccccccccc"
	n := 0
	svc.NewToken = func() (string, []byte, error) {
		n++
		if n == 1 {
			return firstRaw, appauth.HashSessionToken(firstRaw), nil
		}
		return secondRaw, appauth.HashSessionToken(secondRaw), nil
	}

	if _, err := svc.CreateLinkToken(context.Background(), userID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateLinkToken(context.Background(), userID); err != nil {
		t.Fatal(err)
	}

	_, err := svc.ConsumeTelegramLinkToken(context.Background(), firstRaw, 111, 222)
	if !errors.Is(err, telegramsvc.ErrTokenAlreadyUsed) {
		t.Fatalf("expected previous token invalid, got %v", err)
	}
	if _, err := svc.ConsumeTelegramLinkToken(context.Background(), secondRaw, 111, 222); err != nil {
		t.Fatalf("second token should work: %v", err)
	}
}

func TestConsumeExpiredAndInvalidAndReuse(t *testing.T) {
	store := newMemLinkStore()
	svc := newTestService(t, store)
	userID := uuid.New()
	raw := "expire-token-dddddddddddddddddddddddd"
	svc.NewToken = func() (string, []byte, error) {
		return raw, appauth.HashSessionToken(raw), nil
	}

	if _, err := svc.CreateLinkToken(context.Background(), userID); err != nil {
		t.Fatal(err)
	}

	svc.Now = func() time.Time { return time.Date(2026, 12, 4, 12, 20, 0, 0, time.UTC) }
	_, err := svc.ConsumeTelegramLinkToken(context.Background(), raw, 1, 2)
	if !errors.Is(err, telegramsvc.ErrTokenExpired) {
		t.Fatalf("expected expired, got %v", err)
	}

	_, err = svc.ConsumeTelegramLinkToken(context.Background(), "no-such-token", 1, 2)
	if !errors.Is(err, telegramsvc.ErrTokenInvalid) {
		t.Fatalf("expected invalid, got %v", err)
	}

	// Fresh token then reuse
	svc.Now = func() time.Time { return time.Date(2026, 12, 4, 13, 0, 0, 0, time.UTC) }
	reuse := "reuse-token-eeeeeeeeeeeeeeeeeeeeeeee"
	svc.NewToken = func() (string, []byte, error) {
		return reuse, appauth.HashSessionToken(reuse), nil
	}
	if _, err := svc.CreateLinkToken(context.Background(), userID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConsumeTelegramLinkToken(context.Background(), reuse, 10, 20); err != nil {
		t.Fatal(err)
	}
	_, err = svc.ConsumeTelegramLinkToken(context.Background(), reuse, 10, 20)
	if !errors.Is(err, telegramsvc.ErrTokenAlreadyUsed) {
		t.Fatalf("expected already used, got %v", err)
	}
}

func TestConsumeTelegramUserTakenAndUserAlreadyLinked(t *testing.T) {
	store := newMemLinkStore()
	svc := newTestService(t, store)
	userA := uuid.New()
	userB := uuid.New()

	rawA := "token-user-a-ffffffffffffffffffffffff"
	svc.NewToken = func() (string, []byte, error) {
		return rawA, appauth.HashSessionToken(rawA), nil
	}
	if _, err := svc.CreateLinkToken(context.Background(), userA); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConsumeTelegramLinkToken(context.Background(), rawA, 999, 1000); err != nil {
		t.Fatal(err)
	}

	rawB := "token-user-b-gggggggggggggggggggggggg"
	svc.NewToken = func() (string, []byte, error) {
		return rawB, appauth.HashSessionToken(rawB), nil
	}
	if _, err := svc.CreateLinkToken(context.Background(), userB); err != nil {
		t.Fatal(err)
	}
	_, err := svc.ConsumeTelegramLinkToken(context.Background(), rawB, 999, 1001)
	if !errors.Is(err, telegramsvc.ErrTelegramUserTaken) {
		t.Fatalf("expected telegram taken, got %v", err)
	}

	// User A already linked — cannot create another token path that overwrites with different TG.
	// Unlink then re-link different ID via force-insert existing link conflict:
	rawA2 := "token-user-a2-hhhhhhhhhhhhhhhhhhhhhhhh"
	svc.NewToken = func() (string, []byte, error) {
		return rawA2, appauth.HashSessionToken(rawA2), nil
	}
	_, err = svc.CreateLinkToken(context.Background(), userA)
	if !errors.Is(err, telegramsvc.ErrAlreadyLinked) {
		t.Fatalf("expected already linked on create, got %v", err)
	}

	// Simulate token created while link exists (race): force token + consume different TG
	if _, err := store.CreateTelegramLinkToken(context.Background(), domain.TelegramLinkToken{
		ID: uuid.New(), UserID: userA, TokenHash: appauth.HashSessionToken(rawA2),
		ExpiresAt: svc.Now().Add(10 * time.Minute), CreatedAt: svc.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	_, err = svc.ConsumeTelegramLinkToken(context.Background(), rawA2, 12345, 12346)
	if !errors.Is(err, telegramsvc.ErrUserAlreadyLinked) {
		t.Fatalf("expected user already linked, got %v", err)
	}
}

func TestConcurrentConsumeSingleLink(t *testing.T) {
	store := newMemLinkStore()
	svc := newTestService(t, store)
	userID := uuid.New()
	raw := "concurrent-token-iiiiiiiiiiiiiiiiiiiiii"
	svc.NewToken = func() (string, []byte, error) {
		return raw, appauth.HashSessionToken(raw), nil
	}
	if _, err := svc.CreateLinkToken(context.Background(), userID); err != nil {
		t.Fatal(err)
	}

	var success atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(chat int64) {
			defer wg.Done()
			_, err := svc.ConsumeTelegramLinkToken(context.Background(), raw, 555, chat)
			if err == nil {
				success.Add(1)
			}
		}(int64(2000 + i))
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatalf("expected exactly 1 successful consume, got %d", success.Load())
	}
	status, err := svc.GetLinkStatus(context.Background(), userID)
	if err != nil || !status.Linked {
		t.Fatalf("expected linked status, err=%v linked=%v", err, status.Linked)
	}
}

func TestUnlinkAndStatus(t *testing.T) {
	store := newMemLinkStore()
	svc := newTestService(t, store)
	userID := uuid.New()
	other := uuid.New()

	raw := "unlink-token-jjjjjjjjjjjjjjjjjjjjjjjj"
	svc.NewToken = func() (string, []byte, error) {
		return raw, appauth.HashSessionToken(raw), nil
	}
	if _, err := svc.CreateLinkToken(context.Background(), userID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConsumeTelegramLinkToken(context.Background(), raw, 42, 43); err != nil {
		t.Fatal(err)
	}

	st, err := svc.GetLinkStatus(context.Background(), other)
	if err != nil || st.Linked {
		t.Fatalf("other user must not see link: err=%v linked=%v", err, st.Linked)
	}

	if err := svc.Unlink(context.Background(), userID); err != nil {
		t.Fatal(err)
	}
	st, err = svc.GetLinkStatus(context.Background(), userID)
	if err != nil || st.Linked {
		t.Fatalf("expected unlinked, err=%v linked=%v", err, st.Linked)
	}
	// Other users unaffected (none existed).
}

func TestNotificationSettingsDefaultsAndUpdate(t *testing.T) {
	store := newMemLinkStore()
	svc := newTestService(t, store)
	userID := uuid.New()

	view, err := svc.GetNotificationSettings(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if view.TelegramLinked || view.CanReceive || view.Reason != "not_linked" {
		t.Fatalf("unlinked defaults view=%+v", view)
	}
	if !view.TelegramEnabled || view.MinSeverity != domain.SeverityHigh {
		t.Fatalf("product defaults missing: %+v", view)
	}
	if _, ok := store.settings[userID]; ok {
		t.Fatal("GET must not persist defaults")
	}

	updated, err := svc.UpdateNotificationSettings(context.Background(), userID, false, domain.SeverityMedium)
	if err != nil {
		t.Fatal(err)
	}
	if updated.TelegramEnabled || updated.MinSeverity != domain.SeverityMedium || updated.Reason != "not_linked" {
		t.Fatalf("updated view=%+v", updated)
	}

	_, err = svc.UpdateNotificationSettings(context.Background(), userID, true, "NOPE")
	if !errors.Is(err, telegramsvc.ErrInvalidMinSeverity) {
		t.Fatalf("expected invalid severity, got %v", err)
	}

	raw := "settings-link-token-kkkkkkkkkkkkkkkkkkkk"
	svc.NewToken = func() (string, []byte, error) {
		return raw, appauth.HashSessionToken(raw), nil
	}
	if _, err := svc.CreateLinkToken(context.Background(), userID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConsumeTelegramLinkToken(context.Background(), raw, 9001, 9002); err != nil {
		t.Fatal(err)
	}

	enabled, err := svc.UpdateNotificationSettings(context.Background(), userID, true, domain.SeverityCritical)
	if err != nil {
		t.Fatal(err)
	}
	if !enabled.TelegramLinked || !enabled.CanReceive || enabled.Reason != "" {
		t.Fatalf("linked enabled view=%+v", enabled)
	}

	other := uuid.New()
	otherView, err := svc.GetNotificationSettings(context.Background(), other)
	if err != nil {
		t.Fatal(err)
	}
	if otherView.MinSeverity != domain.SeverityHigh || !otherView.TelegramEnabled {
		t.Fatalf("other user must keep defaults, got %+v", otherView)
	}
	if _, ok := store.settings[other]; ok {
		t.Fatal("other user must not inherit persisted settings")
	}
}

func TestDisableNotificationsCancelsPendingDeliveries(t *testing.T) {
	store := newMemLinkStore()
	svc := newTestService(t, store)
	userID := uuid.New()
	other := uuid.New()

	store.deliveries[userID] = []domain.TelegramNotificationDelivery{
		{ID: uuid.New(), UserID: userID, Status: domain.DeliveryStatusPending},
		{ID: uuid.New(), UserID: userID, Status: domain.DeliveryStatusSent},
		{ID: uuid.New(), UserID: userID, Status: domain.DeliveryStatusRetry},
	}
	store.deliveries[other] = []domain.TelegramNotificationDelivery{
		{ID: uuid.New(), UserID: other, Status: domain.DeliveryStatusPending},
	}

	if _, err := svc.UpdateNotificationSettings(context.Background(), userID, true, domain.SeverityHigh); err != nil {
		t.Fatal(err)
	}
	if store.cancelled != 0 {
		t.Fatal("enable must not cancel deliveries")
	}

	if _, err := svc.UpdateNotificationSettings(context.Background(), userID, false, domain.SeverityHigh); err != nil {
		t.Fatal(err)
	}
	if store.cancelled != 2 {
		t.Fatalf("expected 2 cancellations, got %d", store.cancelled)
	}
	for _, d := range store.deliveries[userID] {
		switch d.Status {
		case domain.DeliveryStatusCancelled, domain.DeliveryStatusSent:
		default:
			t.Fatalf("unexpected status after disable: %s", d.Status)
		}
	}
	if store.deliveries[other][0].Status != domain.DeliveryStatusPending {
		t.Fatal("other user deliveries must stay pending")
	}
}

func TestUnlinkCancelsPendingDeliveries(t *testing.T) {
	store := newMemLinkStore()
	svc := newTestService(t, store)
	userID := uuid.New()

	raw := "cancel-unlink-token-llllllllllllllllllll"
	svc.NewToken = func() (string, []byte, error) {
		return raw, appauth.HashSessionToken(raw), nil
	}
	if _, err := svc.CreateLinkToken(context.Background(), userID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConsumeTelegramLinkToken(context.Background(), raw, 77, 78); err != nil {
		t.Fatal(err)
	}
	store.deliveries[userID] = []domain.TelegramNotificationDelivery{
		{ID: uuid.New(), UserID: userID, Status: domain.DeliveryStatusPending},
		{ID: uuid.New(), UserID: userID, Status: domain.DeliveryStatusSent},
	}

	if err := svc.Unlink(context.Background(), userID); err != nil {
		t.Fatal(err)
	}
	if store.cancelled != 1 {
		t.Fatalf("unlink should cancel pending only, got %d", store.cancelled)
	}
	statuses := map[string]int{}
	for _, d := range store.deliveries[userID] {
		statuses[d.Status]++
	}
	if statuses[domain.DeliveryStatusCancelled] != 1 || statuses[domain.DeliveryStatusSent] != 1 {
		t.Fatalf("unexpected statuses after unlink: %v", statuses)
	}
}
