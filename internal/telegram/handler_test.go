package telegram_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	appauth "github.com/Network-Detection-and-Response/backend/internal/auth"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	telegramsvc "github.com/Network-Detection-and-Response/backend/internal/service/telegram"
	tgbot "github.com/Network-Detection-and-Response/backend/internal/telegram"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type memOutbox struct {
	mu   sync.Mutex
	msgs []struct {
		ChatID int64
		Text   string
	}
}

func (m *memOutbox) SendMessage(ctx context.Context, chatID int64, text string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.msgs = append(m.msgs, struct {
		ChatID int64
		Text   string
	}{chatID, text})
	return nil
}

func (m *memOutbox) last() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.msgs) == 0 {
		return ""
	}
	return m.msgs[len(m.msgs)-1].Text
}

type botMemStore struct {
	mu       sync.Mutex
	tokens   map[string]domain.TelegramLinkToken
	links    map[uuid.UUID]domain.UserTelegramLink
	byTG     map[int64]uuid.UUID
	settings map[uuid.UUID]domain.UserNotificationSettings
}

func newBotMemStore() *botMemStore {
	return &botMemStore{
		tokens:   map[string]domain.TelegramLinkToken{},
		links:    map[uuid.UUID]domain.UserTelegramLink{},
		byTG:     map[int64]uuid.UUID{},
		settings: map[uuid.UUID]domain.UserNotificationSettings{},
	}
}

func (m *botMemStore) InvalidateUnusedTelegramLinkTokens(ctx context.Context, userID uuid.UUID, usedAt time.Time) error {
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

func (m *botMemStore) CreateTelegramLinkToken(ctx context.Context, token domain.TelegramLinkToken) (domain.TelegramLinkToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[string(token.TokenHash)] = token
	return token, nil
}

func (m *botMemStore) GetTelegramLinkByUserID(ctx context.Context, userID uuid.UUID) (domain.UserTelegramLink, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	link, ok := m.links[userID]
	if !ok {
		return domain.UserTelegramLink{}, pgx.ErrNoRows
	}
	return link, nil
}

func (m *botMemStore) DeleteTelegramLinkByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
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

func (m *botMemStore) GetTelegramLinkByTelegramUserID(ctx context.Context, telegramUserID int64) (domain.UserTelegramLink, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uid, ok := m.byTG[telegramUserID]
	if !ok {
		return domain.UserTelegramLink{}, pgx.ErrNoRows
	}
	return m.links[uid], nil
}

func (m *botMemStore) DeleteTelegramLinkByTelegramUserID(ctx context.Context, telegramUserID int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uid, ok := m.byTG[telegramUserID]
	if !ok {
		return 0, nil
	}
	delete(m.links, uid)
	delete(m.byTG, telegramUserID)
	return 1, nil
}

func (m *botMemStore) GetUserNotificationSettings(ctx context.Context, userID uuid.UUID) (domain.UserNotificationSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.settings[userID]
	if !ok {
		return domain.UserNotificationSettings{}, pgx.ErrNoRows
	}
	return s, nil
}

func (m *botMemStore) UpsertUserNotificationSettings(ctx context.Context, settings domain.UserNotificationSettings) (domain.UserNotificationSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.settings[settings.UserID]; ok {
		settings.CreatedAt = existing.CreatedAt
	}
	m.settings[settings.UserID] = settings
	return settings, nil
}

func (m *botMemStore) CancelPendingTelegramDeliveriesForUser(ctx context.Context, userID uuid.UUID) (int64, error) {
	return 0, nil
}

func (m *botMemStore) WithinTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return fn(nil)
}

func (m *botMemStore) consume(ctx context.Context, _ pgx.Tx, tokenHash []byte, telegramUserID, telegramChatID int64, now time.Time) (domain.UserTelegramLink, error) {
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
		ID: uuid.New(), UserID: tok.UserID,
		TelegramUserID: telegramUserID, TelegramChatID: telegramChatID,
		LinkedAt: now, CreatedAt: now, UpdatedAt: now,
	}
	m.links[tok.UserID] = link
	m.byTG[telegramUserID] = tok.UserID
	at := now
	tok.UsedAt = &at
	m.tokens[key] = tok
	return link, nil
}

func setupBot(t *testing.T) (*tgbot.Handler, *memOutbox, *telegramsvc.Service, *botMemStore) {
	t.Helper()
	store := newBotMemStore()
	svc := telegramsvc.NewService(store, "ndr_bot", 10*time.Minute)
	svc.Now = func() time.Time { return time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) }
	svc.ConsumeInTx = store.consume
	out := &memOutbox{}
	h := tgbot.NewHandler(svc, out, nil, "ndr_bot")
	return h, out, svc, store
}

func msgUpdate(text string, userID, chatID int64) tgbot.Update {
	return tgbot.Update{
		UpdateID: 1,
		Message: &tgbot.Message{
			MessageID: 10,
			From:      &tgbot.User{ID: userID},
			Chat:      tgbot.Chat{ID: chatID, Type: "private"},
			Text:      text,
		},
	}
}

func TestStartWithoutToken(t *testing.T) {
	h, out, _, _ := setupBot(t)
	h.HandleUpdate(context.Background(), msgUpdate("/start", 1, 2))
	if !strings.Contains(out.last(), "Добро пожаловать") {
		t.Fatalf("welcome expected, got %q", out.last())
	}
}

func TestStartValidToken(t *testing.T) {
	h, out, svc, _ := setupBot(t)
	userID := uuid.New()
	raw := "valid-token-aaaaaaaaaaaaaaaaaaaaaaa"
	svc.NewToken = func() (string, []byte, error) { return raw, appauth.HashSessionToken(raw), nil }
	if _, err := svc.CreateLinkToken(context.Background(), userID); err != nil {
		t.Fatal(err)
	}
	h.HandleUpdate(context.Background(), msgUpdate("/start "+raw, 1001, 2002))
	if !strings.Contains(out.last(), "успешно") {
		t.Fatalf("success expected, got %q", out.last())
	}
	st, err := svc.GetLinkStatusByTelegramUserID(context.Background(), 1001)
	if err != nil || !st.Linked {
		t.Fatalf("expected linked: err=%v linked=%v", err, st.Linked)
	}
}

func TestStartExpiredAndReuseAndConflict(t *testing.T) {
	h, out, svc, store := setupBot(t)
	userA := uuid.New()
	raw := "expire-token-bbbbbbbbbbbbbbbbbbbbbbbb"
	svc.NewToken = func() (string, []byte, error) { return raw, appauth.HashSessionToken(raw), nil }
	if _, err := svc.CreateLinkToken(context.Background(), userA); err != nil {
		t.Fatal(err)
	}
	svc.Now = func() time.Time { return time.Date(2026, 12, 4, 12, 20, 0, 0, time.UTC) }
	h.HandleUpdate(context.Background(), msgUpdate("/start "+raw, 11, 22))
	if !strings.Contains(out.last(), "истекла") {
		t.Fatalf("expired msg: %q", out.last())
	}

	svc.Now = func() time.Time { return time.Date(2026, 12, 4, 13, 0, 0, 0, time.UTC) }
	reuse := "reuse-token-cccccccccccccccccccccccc"
	svc.NewToken = func() (string, []byte, error) { return reuse, appauth.HashSessionToken(reuse), nil }
	if _, err := svc.CreateLinkToken(context.Background(), userA); err != nil {
		t.Fatal(err)
	}
	h.HandleUpdate(context.Background(), msgUpdate("/start "+reuse, 11, 22))
	h.HandleUpdate(context.Background(), msgUpdate("/start "+reuse, 11, 22))
	if !strings.Contains(out.last(), "уже была использована") {
		t.Fatalf("reuse msg: %q", out.last())
	}

	userB := uuid.New()
	taken := "taken-token-dddddddddddddddddddddddd"
	svc.NewToken = func() (string, []byte, error) { return taken, appauth.HashSessionToken(taken), nil }
	if _, err := svc.CreateLinkToken(context.Background(), userB); err != nil {
		t.Fatal(err)
	}
	h.HandleUpdate(context.Background(), msgUpdate("/start "+taken, 11, 22))
	if !strings.Contains(out.last(), "другому аккаунту") {
		t.Fatalf("conflict msg: %q", out.last())
	}
	_ = store
}

func TestStartInvalidFormat(t *testing.T) {
	h, out, _, _ := setupBot(t)
	h.HandleUpdate(context.Background(), msgUpdate("/start not a token", 1, 2))
	if !strings.Contains(out.last(), "Не удалось подтвердить") {
		t.Fatalf("invalid msg: %q", out.last())
	}
	h.HandleUpdate(context.Background(), msgUpdate("/start nosuch", 1, 2))
	if !strings.Contains(out.last(), "Не удалось подтвердить") {
		t.Fatalf("missing token msg: %q", out.last())
	}
}

func TestHelpStatusUnlink(t *testing.T) {
	h, out, svc, _ := setupBot(t)
	h.HandleUpdate(context.Background(), msgUpdate("/help", 1, 2))
	if !strings.Contains(out.last(), "/status") {
		t.Fatalf("help: %q", out.last())
	}

	h.HandleUpdate(context.Background(), msgUpdate("/status", 99, 2))
	if !strings.Contains(out.last(), "не привязан") {
		t.Fatalf("unlinked status: %q", out.last())
	}

	userID := uuid.New()
	raw := "status-token-eeeeeeeeeeeeeeeeeeeeeeee"
	svc.NewToken = func() (string, []byte, error) { return raw, appauth.HashSessionToken(raw), nil }
	if _, err := svc.CreateLinkToken(context.Background(), userID); err != nil {
		t.Fatal(err)
	}
	h.HandleUpdate(context.Background(), msgUpdate("/start "+raw, 99, 2))
	h.HandleUpdate(context.Background(), msgUpdate("/status", 99, 2))
	if !strings.Contains(out.last(), "подключён") {
		t.Fatalf("linked status: %q", out.last())
	}

	h.HandleUpdate(context.Background(), msgUpdate("/unlink", 99, 2))
	if !strings.Contains(out.last(), "/unlink confirm") {
		t.Fatalf("need confirm: %q", out.last())
	}
	// Still linked
	st, _ := svc.GetLinkStatusByTelegramUserID(context.Background(), 99)
	if !st.Linked {
		t.Fatal("unlink without confirm must not remove")
	}

	h.HandleUpdate(context.Background(), msgUpdate("/unlink confirm", 99, 2))
	if !strings.Contains(out.last(), "отключена") {
		t.Fatalf("unlink ok: %q", out.last())
	}
	st, _ = svc.GetLinkStatusByTelegramUserID(context.Background(), 99)
	if st.Linked {
		t.Fatal("expected unlinked")
	}

	h.HandleUpdate(context.Background(), msgUpdate("/unlink confirm", 99, 2))
	if !strings.Contains(out.last(), "нет") {
		t.Fatalf("unlink none: %q", out.last())
	}
}

func TestUnlinkCannotAffectOtherTelegram(t *testing.T) {
	h, out, svc, _ := setupBot(t)
	userID := uuid.New()
	raw := "other-token-ffffffffffffffffffffffff"
	svc.NewToken = func() (string, []byte, error) { return raw, appauth.HashSessionToken(raw), nil }
	if _, err := svc.CreateLinkToken(context.Background(), userID); err != nil {
		t.Fatal(err)
	}
	h.HandleUpdate(context.Background(), msgUpdate("/start "+raw, 501, 601))

	h.HandleUpdate(context.Background(), msgUpdate("/unlink confirm", 999, 601))
	if !strings.Contains(out.last(), "нет") {
		t.Fatalf("other user unlink: %q", out.last())
	}
	st, _ := svc.GetLinkStatusByTelegramUserID(context.Background(), 501)
	if !st.Linked {
		t.Fatal("original link must remain")
	}
}

func TestUnknownCommand(t *testing.T) {
	h, out, _, _ := setupBot(t)
	h.HandleUpdate(context.Background(), msgUpdate("/hack DROP TABLE", 1, 2))
	if !strings.Contains(out.last(), "Неизвестная команда") {
		t.Fatalf("unknown: %q", out.last())
	}
	h.HandleUpdate(context.Background(), msgUpdate("привет", 1, 2))
	if !strings.Contains(out.last(), "Неизвестная команда") {
		t.Fatalf("plain text: %q", out.last())
	}
}
