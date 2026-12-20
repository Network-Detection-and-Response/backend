package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	appauth "github.com/Network-Detection-and-Response/backend/internal/auth"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	httpapi "github.com/Network-Detection-and-Response/backend/internal/http"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	authsvc "github.com/Network-Detection-and-Response/backend/internal/service/auth"
	telegramsvc "github.com/Network-Detection-and-Response/backend/internal/service/telegram"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type memTelegramStore struct {
	*memUserStore
	mu       sync.Mutex
	tokens   map[string]domain.TelegramLinkToken
	links    map[uuid.UUID]domain.UserTelegramLink
	byTG     map[int64]uuid.UUID
	settings map[uuid.UUID]domain.UserNotificationSettings
}

func newMemTelegramStore() *memTelegramStore {
	return &memTelegramStore{
		memUserStore: newMemUserStore(),
		tokens:       map[string]domain.TelegramLinkToken{},
		links:        map[uuid.UUID]domain.UserTelegramLink{},
		byTG:         map[int64]uuid.UUID{},
		settings:     map[uuid.UUID]domain.UserNotificationSettings{},
	}
}

func (m *memTelegramStore) InvalidateUnusedTelegramLinkTokens(ctx context.Context, userID uuid.UUID, usedAt time.Time) error {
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

func (m *memTelegramStore) CreateTelegramLinkToken(ctx context.Context, token domain.TelegramLinkToken) (domain.TelegramLinkToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[string(token.TokenHash)] = token
	return token, nil
}

func (m *memTelegramStore) GetTelegramLinkByUserID(ctx context.Context, userID uuid.UUID) (domain.UserTelegramLink, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	link, ok := m.links[userID]
	if !ok {
		return domain.UserTelegramLink{}, pgx.ErrNoRows
	}
	return link, nil
}

func (m *memTelegramStore) DeleteTelegramLinkByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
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

func (m *memTelegramStore) GetTelegramLinkByTelegramUserID(ctx context.Context, telegramUserID int64) (domain.UserTelegramLink, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	userID, ok := m.byTG[telegramUserID]
	if !ok {
		return domain.UserTelegramLink{}, pgx.ErrNoRows
	}
	return m.links[userID], nil
}

func (m *memTelegramStore) DeleteTelegramLinkByTelegramUserID(ctx context.Context, telegramUserID int64) (int64, error) {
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

func (m *memTelegramStore) GetUserNotificationSettings(ctx context.Context, userID uuid.UUID) (domain.UserNotificationSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.settings[userID]
	if !ok {
		return domain.UserNotificationSettings{}, pgx.ErrNoRows
	}
	return s, nil
}

func (m *memTelegramStore) UpsertUserNotificationSettings(ctx context.Context, settings domain.UserNotificationSettings) (domain.UserNotificationSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.settings[settings.UserID]; ok {
		settings.CreatedAt = existing.CreatedAt
	}
	m.settings[settings.UserID] = settings
	return settings, nil
}

func (m *memTelegramStore) CancelPendingTelegramDeliveriesForUser(ctx context.Context, userID uuid.UUID) (int64, error) {
	return 0, nil
}

func (m *memTelegramStore) WithinTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return fn(nil)
}

func (m *memTelegramStore) consume(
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

func telegramTestRouter(t *testing.T, botUsername string) (http.Handler, *authsvc.Service, *memTelegramStore, *telegramsvc.Service) {
	t.Helper()
	cfg := testAuthConfig()
	cfg.TelegramBotUsername = botUsername
	cfg.TelegramLinkTokenTTL = 10 * time.Minute
	store := newMemTelegramStore()
	authSvc := authsvc.NewService(store, time.Hour)
	authSvc.HashPassword = func(p string) (string, error) { return "hash:" + p, nil }
	authSvc.VerifyPassword = func(password, encodedHash string) error {
		if encodedHash == "hash:"+password {
			return nil
		}
		return appauth.ErrPasswordMismatch
	}
	legalSvc := attachMemoryLegal(t, authSvc)
	tgSvc := telegramsvc.NewService(store, botUsername, cfg.TelegramLinkTokenTTL)
	tgSvc.ConsumeInTx = store.consume
	deps := httpapi.Dependencies{
		Config:          cfg,
		DB:              dbOK{},
		FlowEnqueuer:    &memQueue{},
		AuthService:     authSvc,
		LegalService:    legalSvc,
		TelegramService: tgSvc,
	}
	wireTestHTTPBase(&deps)
	return httpapi.NewRouter(deps), authSvc, store, tgSvc
}

func decodeData(t *testing.T, body []byte, dest any) {
	t.Helper()
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("unmarshal envelope: %v body=%s", err, body)
	}
	if err := json.Unmarshal(envelope.Data, dest); err != nil {
		t.Fatalf("unmarshal data: %v", err)
	}
}

func TestTelegramLinkTokenUnauthorized(t *testing.T) {
	r, _, _, _ := telegramTestRouter(t, "ndr_bot")
	req := withCSRFOrigin(httptest.NewRequest(http.MethodPost, "/api/v1/telegram/link-token", bytes.NewReader([]byte("{}"))))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestTelegramLinkTokenAuthorizedCreatesToken(t *testing.T) {
	r, authSvc, store, _ := telegramTestRouter(t, "ndr_bot")
	token := registerSession(t, authSvc)

	req := withCSRFOrigin(withSessionCookie(
		httptest.NewRequest(http.MethodPost, "/api/v1/telegram/link-token", bytes.NewReader(testConsentBody())),
		token,
	))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var dto struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
		DeepLink  string `json:"deep_link"`
	}
	decodeData(t, w.Body.Bytes(), &dto)
	if dto.Token == "" || dto.DeepLink == "" || dto.ExpiresAt == "" {
		t.Fatalf("incomplete dto: %+v", dto)
	}
	if dto.DeepLink != "https://t.me/ndr_bot?start="+dto.Token {
		t.Fatalf("deep_link=%q", dto.DeepLink)
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	hash := string(appauth.HashSessionToken(dto.Token))
	tok, ok := store.tokens[hash]
	if !ok {
		t.Fatal("hash not stored")
	}
	for k := range store.tokens {
		if k == dto.Token {
			t.Fatal("raw token must not be a map key / stored plaintext")
		}
		_ = tok
	}
}

func TestTelegramLinkTokenMissingUsername(t *testing.T) {
	r, authSvc, _, _ := telegramTestRouter(t, "")
	token := registerSession(t, authSvc)
	req := withCSRFOrigin(withSessionCookie(
		httptest.NewRequest(http.MethodPost, "/api/v1/telegram/link-token", bytes.NewReader(testConsentBody())),
		token,
	))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestTelegramLinkStatusAndUnlinkCSRF(t *testing.T) {
	r, authSvc, store, tgSvc := telegramTestRouter(t, "ndr_bot")
	token := registerSession(t, authSvc)

	// Status unlinked
	getReq := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/telegram/link", nil), token)
	gw := httptest.NewRecorder()
	r.ServeHTTP(gw, getReq)
	if gw.Code != http.StatusOK {
		t.Fatalf("get status=%d", gw.Code)
	}
	var status struct {
		Linked bool `json:"linked"`
	}
	decodeData(t, gw.Body.Bytes(), &status)
	if status.Linked {
		t.Fatal("expected unlinked")
	}

	// DELETE without CSRF
	delNoCSRF := withSessionCookie(httptest.NewRequest(http.MethodDelete, "/api/v1/telegram/link", nil), token)
	dw := httptest.NewRecorder()
	r.ServeHTTP(dw, delNoCSRF)
	if dw.Code != http.StatusForbidden {
		t.Fatalf("delete without CSRF: status=%d body=%s", dw.Code, dw.Body.String())
	}

	// Seed a link for this user via consume
	result, fieldErrs, err := authSvc.Register(context.Background(), "Other", "Other", uniqueLogin("ot"), "password-15chars", testRegisterAcceptance())
	if err != nil || len(fieldErrs) > 0 {
		// reuse current session's user instead
		_ = result
	}
	su, err := authSvc.ResolveSession(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	raw := "http-test-token-kkkkkkkkkkkkkkkkkkkkkk"
	_ = store.InvalidateUnusedTelegramLinkTokens(context.Background(), su.User.ID, time.Now().UTC())
	_, _ = store.CreateTelegramLinkToken(context.Background(), domain.TelegramLinkToken{
		ID: uuid.New(), UserID: su.User.ID, TokenHash: appauth.HashSessionToken(raw),
		ExpiresAt: time.Now().UTC().Add(10 * time.Minute), CreatedAt: time.Now().UTC(),
	})
	if _, err := tgSvc.ConsumeTelegramLinkToken(context.Background(), raw, 777, 778); err != nil {
		t.Fatalf("consume seed: %v", err)
	}

	get2 := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/telegram/link", nil), token)
	g2 := httptest.NewRecorder()
	r.ServeHTTP(g2, get2)
	var linked struct {
		Linked         bool    `json:"linked"`
		TelegramUserID *string `json:"telegram_user_id"`
		LinkedAt       *string `json:"linked_at"`
	}
	decodeData(t, g2.Body.Bytes(), &linked)
	if !linked.Linked || linked.TelegramUserID == nil || *linked.TelegramUserID != "777" {
		t.Fatalf("linked dto=%+v", linked)
	}

	del := withCSRFOrigin(withSessionCookie(httptest.NewRequest(http.MethodDelete, "/api/v1/telegram/link", nil), token))
	d2 := httptest.NewRecorder()
	r.ServeHTTP(d2, del)
	if d2.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", d2.Code, d2.Body.String())
	}

	get3 := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/telegram/link", nil), token)
	g3 := httptest.NewRecorder()
	r.ServeHTTP(g3, get3)
	decodeData(t, g3.Body.Bytes(), &status)
	if status.Linked {
		t.Fatal("expected unlinked after delete")
	}
}

func TestTelegramLinkStatusRequiresSession(t *testing.T) {
	r, _, _, _ := telegramTestRouter(t, "ndr_bot")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/telegram/link", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d", w.Code)
	}
}

func TestTelegramNotificationSettingsUnauthorized(t *testing.T) {
	r, _, _, _ := telegramTestRouter(t, "ndr_bot")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/telegram/notification-settings", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d", w.Code)
	}
}

func TestTelegramNotificationSettingsGetPutAndCSRF(t *testing.T) {
	r, authSvc, store, tgSvc := telegramTestRouter(t, "ndr_bot")
	token := registerSession(t, authSvc)

	getReq := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/telegram/notification-settings", nil), token)
	gw := httptest.NewRecorder()
	r.ServeHTTP(gw, getReq)
	if gw.Code != http.StatusOK {
		t.Fatalf("get status=%d body=%s", gw.Code, gw.Body.String())
	}
	var got struct {
		TelegramLinked  bool   `json:"telegram_linked"`
		TelegramEnabled bool   `json:"telegram_enabled"`
		MinSeverity     string `json:"min_severity"`
		Effective       struct {
			CanReceive bool    `json:"can_receive"`
			Reason     *string `json:"reason"`
		} `json:"effective"`
	}
	decodeData(t, gw.Body.Bytes(), &got)
	if got.TelegramLinked || !got.TelegramEnabled || got.MinSeverity != "HIGH" {
		t.Fatalf("defaults dto=%+v", got)
	}
	if got.Effective.CanReceive || got.Effective.Reason == nil || *got.Effective.Reason != "not_linked" {
		t.Fatalf("effective=%+v", got.Effective)
	}

	putNoCSRF := withSessionCookie(
		httptest.NewRequest(http.MethodPut, "/api/v1/telegram/notification-settings",
			bytes.NewBufferString(`{"telegram_enabled":false,"min_severity":"MEDIUM"}`)),
		token,
	)
	putNoCSRF.Header.Set("Content-Type", "application/json")
	pw := httptest.NewRecorder()
	r.ServeHTTP(pw, putNoCSRF)
	if pw.Code != http.StatusForbidden {
		t.Fatalf("put without CSRF status=%d body=%s", pw.Code, pw.Body.String())
	}

	putBad := withCSRFOrigin(withSessionCookie(
		httptest.NewRequest(http.MethodPut, "/api/v1/telegram/notification-settings",
			bytes.NewBufferString(`{"telegram_enabled":true,"min_severity":"ULTRA"}`)),
		token,
	))
	putBad.Header.Set("Content-Type", "application/json")
	bw := httptest.NewRecorder()
	r.ServeHTTP(bw, putBad)
	if bw.Code != http.StatusBadRequest {
		t.Fatalf("invalid severity status=%d body=%s", bw.Code, bw.Body.String())
	}

	putOK := withCSRFOrigin(withSessionCookie(
		httptest.NewRequest(http.MethodPut, "/api/v1/telegram/notification-settings",
			bytes.NewBufferString(`{"telegram_enabled":false,"min_severity":"MEDIUM"}`)),
		token,
	))
	putOK.Header.Set("Content-Type", "application/json")
	ow := httptest.NewRecorder()
	r.ServeHTTP(ow, putOK)
	if ow.Code != http.StatusOK {
		t.Fatalf("put status=%d body=%s", ow.Code, ow.Body.String())
	}
	decodeData(t, ow.Body.Bytes(), &got)
	if got.TelegramEnabled || got.MinSeverity != "MEDIUM" {
		t.Fatalf("after put dto=%+v", got)
	}

	su, err := authSvc.ResolveSession(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	raw := "settings-http-token-llllllllllllllllllll"
	_, _ = store.CreateTelegramLinkToken(context.Background(), domain.TelegramLinkToken{
		ID: uuid.New(), UserID: su.User.ID, TokenHash: appauth.HashSessionToken(raw),
		ExpiresAt: time.Now().UTC().Add(10 * time.Minute), CreatedAt: time.Now().UTC(),
	})
	if _, err := tgSvc.ConsumeTelegramLinkToken(context.Background(), raw, 4242, 4243); err != nil {
		t.Fatalf("consume: %v", err)
	}

	putOn := withCSRFOrigin(withSessionCookie(
		httptest.NewRequest(http.MethodPut, "/api/v1/telegram/notification-settings",
			bytes.NewBufferString(`{"telegram_enabled":true,"min_severity":"HIGH"}`)),
		token,
	))
	putOn.Header.Set("Content-Type", "application/json")
	onw := httptest.NewRecorder()
	r.ServeHTTP(onw, putOn)
	if onw.Code != http.StatusOK {
		t.Fatalf("put on status=%d body=%s", onw.Code, onw.Body.String())
	}
	decodeData(t, onw.Body.Bytes(), &got)
	if !got.TelegramLinked || !got.TelegramEnabled || !got.Effective.CanReceive || got.Effective.Reason != nil {
		t.Fatalf("linked enabled dto=%+v", got)
	}

	// Isolation: second user keeps defaults and cannot see first user's persisted values via own GET.
	reg2, fieldErrs, err := authSvc.Register(context.Background(), "Tester2", "Test2", uniqueLogin("set2"), "password-15chars", testRegisterAcceptance())
	if err != nil || len(fieldErrs) > 0 {
		t.Fatalf("register second user: err=%v fields=%v", err, fieldErrs)
	}
	token2 := reg2.RawToken
	get2 := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/telegram/notification-settings", nil), token2)
	g2 := httptest.NewRecorder()
	r.ServeHTTP(g2, get2)
	var other struct {
		MinSeverity     string `json:"min_severity"`
		TelegramEnabled bool   `json:"telegram_enabled"`
		TelegramLinked  bool   `json:"telegram_linked"`
	}
	decodeData(t, g2.Body.Bytes(), &other)
	if other.MinSeverity != "HIGH" || !other.TelegramEnabled || other.TelegramLinked {
		t.Fatalf("second user isolation failed: %+v", other)
	}
}
