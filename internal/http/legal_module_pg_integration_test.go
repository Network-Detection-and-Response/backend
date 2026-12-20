package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/config"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	httpapi "github.com/Network-Detection-and-Response/backend/internal/http"
	"github.com/Network-Detection-and-Response/backend/internal/legal"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	authsvc "github.com/Network-Detection-and-Response/backend/internal/service/auth"
	legalsvc "github.com/Network-Detection-and-Response/backend/internal/service/legal"
	telegramsvc "github.com/Network-Detection-and-Response/backend/internal/service/telegram"
	"github.com/Network-Detection-and-Response/backend/internal/service/telegramsend"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func legalPG(t *testing.T) (*postgres.Store, func()) {
	t.Helper()
	url := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if url == "" {
		t.Fatal("DATABASE_URL is required for legal PostgreSQL integration tests")
	}
	if strings.Contains(url, "production") || strings.Contains(url, "ndr_app") {
		t.Fatalf("refusing to run against a production-looking DATABASE_URL")
	}
	store, cleanup := authTestDB(t)
	return store, cleanup
}

type legalPGEnv struct {
	store    *postgres.Store
	legalSvc *legalsvc.Service
	authSvc  *authsvc.Service
	tgSvc    *telegramsvc.Service
	router   http.Handler
}

func legalPGRouter(t *testing.T, store *postgres.Store) *legalPGEnv {
	t.Helper()
	cfg := config.Config{
		SensorAPIKey:          "k",
		MaxBodyBytes:          1 << 20,
		MaxFlowsPerBatch:      100,
		CORSAllowedOrigins:    []string{"http://127.0.0.1:5173"},
		SessionTTL:            time.Hour,
		AuthCookieSecure:      false,
		AuthCookieName:        "ndr_session",
		AuthRateLimitRegister: 200,
		AuthRateLimitLogin:    200,
		AuthRateLimitWindow:   time.Minute,
		TelegramBotUsername:   "ndr_legal_test_bot",
		TelegramLinkTokenTTL:  10 * time.Minute,
	}
	legalSvc := legalsvc.NewService(store)
	if err := legalSvc.Sync(context.Background()); err != nil {
		t.Fatalf("legal sync: %v", err)
	}
	authSvc := authsvc.NewService(store, cfg.SessionTTL)
	authSvc.Legal = legalSvc
	authSvc.RequireLegalAcceptance = true
	legalSvc.AcceptanceRequired = true
	tgSvc := telegramsvc.NewService(store, cfg.TelegramBotUsername, cfg.TelegramLinkTokenTTL)
	tgSvc.Consent = legalSvc
	r := httpapi.NewRouter(httpapi.Dependencies{
		Config:          cfg,
		DB:              dbOK{},
		FlowEnqueuer:    &memQueue{},
		AuthService:     authSvc,
		LegalService:    legalSvc,
		TelegramService: tgSvc,
		TenantResolver: httpapi.TenantResolverAdapter{
			ListFn: func(c *gin.Context, userID uuid.UUID) ([]domain.OrganizationMembership, []domain.Organization, error) {
				return store.ListActiveMembershipsByUserID(c.Request.Context(), userID)
			},
		},
	})
	return &legalPGEnv{store: store, legalSvc: legalSvc, authSvc: authSvc, tgSvc: tgSvc, router: r}
}

func restoreEmbeddedCatalog(t *testing.T, env *legalPGEnv) {
	t.Helper()
	if err := env.legalSvc.Sync(context.Background()); err != nil {
		t.Fatalf("restore catalog: %v", err)
	}
}

func publishUserAgreement(t *testing.T, env *legalPGEnv, version string, reaccept bool) legal.Document {
	t.Helper()
	docs, err := legal.Load()
	if err != nil {
		t.Fatal(err)
	}
	updated := make([]legal.Document, 0, len(docs))
	var published legal.Document
	for _, d := range docs {
		if d.Type == legal.TypeUserAgreement {
			d.Version = version
			d.Content = d.Content + "\n\n<!-- integration revision " + version + " -->\n"
			d.ContentSHA256 = legal.SHA256Hex([]byte(d.Content))
			d.RequiresReacceptance = reaccept
			published = d
		}
		updated = append(updated, d)
	}
	if err := env.store.SyncLegalCatalog(context.Background(), updated); err != nil {
		t.Fatalf("publish %s: %v", version, err)
	}
	return published
}

func mustUserID(t *testing.T, store *postgres.Store, login string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := store.Pool().QueryRow(context.Background(), `SELECT id FROM users WHERE login_normalized=$1`, strings.ToLower(login)).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func mustOrgID(t *testing.T, store *postgres.Store, userID uuid.UUID) uuid.UUID {
	t.Helper()
	_, orgs, err := store.ListActiveMembershipsByUserID(context.Background(), userID)
	if err != nil || len(orgs) == 0 {
		t.Fatalf("org for user: %v orgs=%d", err, len(orgs))
	}
	return orgs[0].ID
}

func getJSON(t *testing.T, r http.Handler, path, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "ndr_session", Value: cookie})
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func postJSON(t *testing.T, r http.Handler, path, cookie string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := withOrigin(httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw)))
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "ndr_session", Value: cookie})
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func deleteJSON(t *testing.T, r http.Handler, path, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	req := withOrigin(httptest.NewRequest(http.MethodDelete, path, nil))
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "ndr_session", Value: cookie})
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestLegalModulePGPublicDocuments(t *testing.T) {
	store, cleanup := legalPG(t)
	defer cleanup()
	env := legalPGRouter(t, store)

	for _, path := range []string{
		"/api/v1/legal/current",
		"/api/v1/legal/documents/user_agreement",
		"/api/v1/legal/documents/privacy_policy",
		"/api/v1/legal/documents/personal_data_consent",
		"/api/v1/legal/documents/terms",
		"/api/v1/legal/documents/privacy",
		"/api/v1/legal/documents/personal-data-consent",
	} {
		w := getJSON(t, env.router, path, "")
		if w.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, w.Code, w.Body.String())
		}
	}

	w := getJSON(t, env.router, "/api/v1/legal/documents/user_agreement", "")
	var doc struct {
		Version       string `json:"version"`
		Content       string `json:"content"`
		ContentSHA256 string `json:"content_sha256"`
	}
	decodeData(t, w.Body.Bytes(), &doc)
	ua, err := legal.Current(legal.TypeUserAgreement)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Version != ua.Version || doc.ContentSHA256 != ua.ContentSHA256 || doc.Content != ua.Content {
		t.Fatal("public document does not match current catalog edition")
	}
	if legal.SHA256Hex([]byte(doc.Content)) != doc.ContentSHA256 {
		t.Fatal("served content hash mismatch")
	}
}

func TestLegalModulePGRegistrationScenarios(t *testing.T) {
	store, cleanup := legalPG(t)
	defer cleanup()
	env := legalPGRouter(t, store)
	ua, err := legal.Current(legal.TypeUserAgreement)
	if err != nil {
		t.Fatal(err)
	}

	denied := postRegister(t, env.router, map[string]any{
		"name": "Ann", "nickname": "Ann", "login": uniqueLogin("deny"), "password": "password-15chars",
	})
	if denied.Code != http.StatusBadRequest {
		t.Fatalf("no acceptance status=%d body=%s", denied.Code, denied.Body.String())
	}

	unknown := postRegister(t, env.router, map[string]any{
		"name": "Ann", "nickname": "Ann", "login": uniqueLogin("unk"), "password": "password-15chars",
		"accepted_user_agreement": true, "user_agreement_version": "9.9",
	})
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown version status=%d body=%s", unknown.Code, unknown.Body.String())
	}

	oldContent := "historical-user-agreement"
	if err := env.store.SyncLegalCatalog(context.Background(), append([]legal.Document{}, mustLoadDocs(t)...)); err != nil {
		t.Fatal(err)
	}
	_, err = store.Pool().Exec(context.Background(), `
INSERT INTO legal_document_editions (
    id, document_type, version, title, content, content_sha256, effective_at,
    is_current, requires_reacceptance, required_at_registration
) VALUES ($1,'user_agreement','0.9','old',$2,$3,'2026-01-01', FALSE, FALSE, TRUE)
ON CONFLICT (document_type, version) DO NOTHING`,
		uuid.New(), oldContent, legal.SHA256Hex([]byte(oldContent)))
	if err != nil {
		t.Fatal(err)
	}
	outdated := postRegister(t, env.router, map[string]any{
		"name": "Ann", "nickname": "Ann", "login": uniqueLogin("old"), "password": "password-15chars",
		"accepted_user_agreement": true, "user_agreement_version": "0.9",
	})
	if outdated.Code != http.StatusBadRequest {
		t.Fatalf("outdated version status=%d body=%s", outdated.Code, outdated.Body.String())
	}

	login := uniqueLogin("okreg")
	created := postRegister(t, env.router, registerPayload("Ann", "Ann", login, "password-15chars"))
	if created.Code != http.StatusCreated {
		t.Fatalf("current version status=%d body=%s", created.Code, created.Body.String())
	}
	userID := mustUserID(t, store, login)
	history, err := store.ListLegalAcceptancesByUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 {
		t.Fatalf("want 1 acceptance, got %d", len(history))
	}
	if history[0].DocumentVersion != ua.Version || history[0].DocumentContentHash != ua.ContentSHA256 {
		t.Fatalf("stored version/hash mismatch: %+v", history[0])
	}
	if history[0].ConfirmationMethod != legal.MethodRegistrationCheckbox {
		t.Fatalf("method=%s", history[0].ConfirmationMethod)
	}

	dup := postRegister(t, env.router, registerPayload("Ann", "Ann", login, "password-15chars"))
	if dup.Code != http.StatusConflict {
		t.Fatalf("duplicate login status=%d body=%s", dup.Code, dup.Body.String())
	}
	history, err = store.ListLegalAcceptancesByUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 {
		t.Fatalf("duplicate register must not add acceptance, got %d", len(history))
	}

	loginBody, _ := json.Marshal(map[string]string{"login": login, "password": "password-15chars"})
	lw := httptest.NewRecorder()
	env.router.ServeHTTP(lw, withOrigin(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))))
	if lw.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", lw.Code, lw.Body.String())
	}
}

func mustLoadDocs(t *testing.T) []legal.Document {
	t.Helper()
	docs, err := legal.Load()
	if err != nil {
		t.Fatal(err)
	}
	return docs
}

func TestLegalModulePGReacceptanceAndHistory(t *testing.T) {
	store, cleanup := legalPG(t)
	defer cleanup()
	env := legalPGRouter(t, store)
	defer restoreEmbeddedCatalog(t, env)

	login := uniqueLogin("reacc")
	created := postRegister(t, env.router, registerPayload("Re", "Re", login, "password-15chars"))
	if created.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", created.Code, created.Body.String())
	}
	cookie := readSetCookie(created, "ndr_session")
	userID := mustUserID(t, store, login)

	publishUserAgreement(t, env, "1.1", false)
	st := getJSON(t, env.router, "/api/v1/legal/status", cookie)
	if st.Code != http.StatusOK {
		t.Fatalf("status after 1.1 false: %d %s", st.Code, st.Body.String())
	}
	var status struct {
		RequiresReacceptance  bool   `json:"requires_reacceptance"`
		UserAgreementVersion  string `json:"user_agreement_version"`
		UserAgreementAccepted bool   `json:"user_agreement_accepted"`
	}
	decodeData(t, st.Body.Bytes(), &status)
	if status.RequiresReacceptance {
		t.Fatal("requires_reacceptance=false must not block existing users")
	}
	if status.UserAgreementVersion != "1.1" {
		t.Fatalf("current version=%s", status.UserAgreementVersion)
	}

	loginBody, _ := json.Marshal(map[string]string{"login": login, "password": "password-15chars"})
	lw := httptest.NewRecorder()
	env.router.ServeHTTP(lw, withOrigin(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))))
	if lw.Code != http.StatusOK {
		t.Fatalf("login after non-blocking edition status=%d", lw.Code)
	}

	publishUserAgreement(t, env, "1.2", true)
	st = getJSON(t, env.router, "/api/v1/legal/status", cookie)
	decodeData(t, st.Body.Bytes(), &status)
	if !status.RequiresReacceptance || status.UserAgreementVersion != "1.2" {
		t.Fatalf("expected reacceptance for 1.2: %+v", status)
	}

	acc := postJSON(t, env.router, "/api/v1/legal/accept", cookie, map[string]any{
		"accepted": true, "user_agreement_version": "1.2",
	})
	if acc.Code != http.StatusOK {
		t.Fatalf("reaccept status=%d body=%s", acc.Code, acc.Body.String())
	}
	history, err := store.ListLegalAcceptancesByUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 {
		t.Fatalf("history must keep previous acceptance, got %d", len(history))
	}
	versions := map[string]string{}
	for _, h := range history {
		versions[h.DocumentVersion] = h.DocumentContentHash
	}
	ua, _ := legal.Current(legal.TypeUserAgreement)
	if versions["1.0"] != ua.ContentSHA256 {
		t.Fatal("original 1.0 acceptance hash was not preserved")
	}
	if versions["1.2"] == "" {
		t.Fatal("missing 1.2 acceptance")
	}

	st = getJSON(t, env.router, "/api/v1/legal/status", cookie)
	decodeData(t, st.Body.Bytes(), &status)
	if status.RequiresReacceptance || !status.UserAgreementAccepted {
		t.Fatalf("after reaccept: %+v", status)
	}
}

func TestLegalModulePGContentHashMismatch(t *testing.T) {
	store, cleanup := legalPG(t)
	defer cleanup()
	env := legalPGRouter(t, store)

	ua, err := store.GetCurrentLegalEdition(context.Background(), legal.TypeUserAgreement)
	if err != nil {
		t.Fatal(err)
	}
	original := ua.Content
	if _, err := store.Pool().Exec(context.Background(), `
UPDATE legal_document_editions SET content = content || $2 WHERE id = $1`, ua.ID, "\nTAMPERED"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = store.Pool().Exec(context.Background(), `UPDATE legal_document_editions SET content=$2 WHERE id=$1`, ua.ID, original)
		restoreEmbeddedCatalog(t, env)
	}()

	w := getJSON(t, env.router, "/api/v1/legal/documents/user_agreement", "")
	if w.Code == http.StatusOK {
		var doc struct {
			Content       string `json:"content"`
			ContentSHA256 string `json:"content_sha256"`
		}
		decodeData(t, w.Body.Bytes(), &doc)
		if legal.SHA256Hex([]byte(doc.Content)) != doc.ContentSHA256 {
			t.Fatalf("GET served content whose SHA-256 does not match stored hash")
		}
		t.Fatal("tampered edition was served as OK")
	}

	syncErr := env.legalSvc.Sync(context.Background())
	if syncErr == nil {
		t.Fatal("catalog sync must refuse stored content whose hash no longer matches")
	}
}

func TestLegalModulePGTelegramConsentLifecycle(t *testing.T) {
	store, cleanup := legalPG(t)
	defer cleanup()
	env := legalPGRouter(t, store)
	drainLegalOutbox(t, store)
	drainLegalDeliveries(t, store)

	login := uniqueLogin("tgleg")
	created := postRegister(t, env.router, registerPayload("Tg", "Tg", login, "password-15chars"))
	if created.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", created.Code, created.Body.String())
	}
	cookie := readSetCookie(created, "ndr_session")
	userID := mustUserID(t, store, login)
	orgID := mustOrgID(t, store, userID)

	noConsent := postJSON(t, env.router, "/api/v1/telegram/link-token", cookie, map[string]any{})
	if noConsent.Code != http.StatusForbidden {
		t.Fatalf("link token without consent status=%d body=%s", noConsent.Code, noConsent.Body.String())
	}

	consent, err := legal.Current(legal.TypePersonalDataConsent)
	if err != nil {
		t.Fatal(err)
	}
	issued := postJSON(t, env.router, "/api/v1/telegram/link-token", cookie, map[string]any{
		"accepted_personal_data_consent": true,
		"personal_data_consent_version":  consent.Version,
	})
	if issued.Code != http.StatusOK {
		t.Fatalf("link token with consent status=%d body=%s", issued.Code, issued.Body.String())
	}
	var tokenDTO struct {
		Token string `json:"token"`
	}
	decodeData(t, issued.Body.Bytes(), &tokenDTO)
	if tokenDTO.Token == "" {
		t.Fatal("empty link token")
	}

	history, err := store.ListLegalAcceptancesByUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	var consentAcc *domain.LegalAcceptance
	for i := range history {
		if history[i].DocumentType == legal.TypePersonalDataConsent {
			consentAcc = &history[i]
		}
	}
	if consentAcc == nil {
		t.Fatal("consent acceptance was not stored")
	}
	if consentAcc.DocumentVersion != consent.Version || consentAcc.DocumentContentHash != consent.ContentSHA256 {
		t.Fatalf("consent version/hash mismatch: %+v", consentAcc)
	}
	if consentAcc.ConfirmationMethod != legal.MethodTelegramLinkConsent {
		t.Fatalf("consent method=%s", consentAcc.ConfirmationMethod)
	}

	chatID := uniqueTelegramID()
	if _, err := env.tgSvc.ConsumeTelegramLinkToken(context.Background(), tokenDTO.Token, chatID, chatID); err != nil {
		t.Fatalf("consume token: %v", err)
	}
	link, err := store.GetTelegramLinkByUserID(context.Background(), userID)
	if err != nil {
		t.Fatalf("link missing: %v", err)
	}
	if link.TelegramChatID != chatID {
		t.Fatalf("chat_id=%d", link.TelegramChatID)
	}

	inc := insertLegalIncident(t, store, orgID, userID, domain.SeverityCritical)
	if err := enqueueLegalOutbox(t, store, inc); err != nil {
		t.Fatal(err)
	}
	res := fanoutLegalIncident(t, store, inc.ID, "legal-fanout")
	if res.DeliveriesCreated < 1 {
		t.Fatalf("expected a pending delivery before revoke, created=%d", res.DeliveriesCreated)
	}
	deliveries, err := store.ListTelegramDeliveriesByUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(deliveries) == 0 || deliveries[0].Status != domain.DeliveryStatusPending {
		t.Fatalf("pending delivery missing: %+v", deliveries)
	}

	sender := &countingSender{}
	worker := telegramsend.NewWorker(store, sender, nil, telegramsend.Config{Enabled: true, BatchSize: 20, RetryBaseDelay: time.Millisecond})
	if err := sendUntilUserDeliverySettled(t, store, worker, userID, domain.DeliveryStatusSent); err != nil {
		t.Fatalf("send before revoke: %v", err)
	}
	if sender.countChat(chatID) < 1 {
		sent, _ := store.ListTelegramDeliveriesByUser(context.Background(), userID)
		t.Fatalf("expected mock send before revoke calls=%d deliveries=%+v", sender.countChat(chatID), sent)
	}

	retryInc := insertLegalIncident(t, store, orgID, userID, domain.SeverityCritical)
	if err := enqueueLegalOutbox(t, store, retryInc); err != nil {
		t.Fatal(err)
	}
	fanoutLegalIncident(t, store, retryInc.ID, "legal-fanout-retry")
	failing := &countingSender{failTemporary: true}
	failWorker := telegramsend.NewWorker(store, failing, nil, telegramsend.Config{Enabled: true, BatchSize: 20, RetryBaseDelay: time.Hour})
	if err := sendUntilUserDeliverySettled(t, store, failWorker, userID, domain.DeliveryStatusRetry); err != nil {
		t.Fatalf("retry seed: %v", err)
	}
	afterFail, err := store.ListTelegramDeliveriesByUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	var sawRetry bool
	for _, d := range afterFail {
		if d.Status == domain.DeliveryStatusRetry {
			sawRetry = true
		}
	}
	if !sawRetry {
		t.Fatalf("expected a retry delivery, got %+v", afterFail)
	}

	pendingInc := insertLegalIncident(t, store, orgID, userID, domain.SeverityCritical)
	if err := enqueueLegalOutbox(t, store, pendingInc); err != nil {
		t.Fatal(err)
	}
	fanoutLegalIncident(t, store, pendingInc.ID, "legal-fanout-pending")

	unlink := deleteJSON(t, env.router, "/api/v1/telegram/link", cookie)
	if unlink.Code != http.StatusOK {
		t.Fatalf("unlink status=%d body=%s", unlink.Code, unlink.Body.String())
	}

	afterRevoke, err := store.ListTelegramDeliveriesByUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range afterRevoke {
		if d.Status == domain.DeliveryStatusPending || d.Status == domain.DeliveryStatusRetry || d.Status == domain.DeliveryStatusSending {
			t.Fatalf("delivery %s remained %s after consent revoke/unlink", d.ID, d.Status)
		}
	}

	postRevokeSender := &countingSender{}
	postWorker := telegramsend.NewWorker(store, postRevokeSender, nil, telegramsend.Config{Enabled: true, BatchSize: 20})
	if _, err := postWorker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if postRevokeSender.countChat(chatID) != 0 {
		t.Fatalf("notifications were sent after revoke: %d", postRevokeSender.countChat(chatID))
	}

	newInc := insertLegalIncident(t, store, orgID, userID, domain.SeverityCritical)
	if err := enqueueLegalOutbox(t, store, newInc); err != nil {
		t.Fatal(err)
	}
	fan := fanoutLegalIncident(t, store, newInc.ID, "legal-fanout-after")
	if fan.DeliveriesCreated != 0 {
		t.Fatalf("new deliveries created after revoke: %d", fan.DeliveriesCreated)
	}

	reissue := postJSON(t, env.router, "/api/v1/telegram/link-token", cookie, map[string]any{})
	if reissue.Code != http.StatusForbidden {
		t.Fatalf("after revoke, link token without new consent status=%d body=%s", reissue.Code, reissue.Body.String())
	}
}

type countingSender struct {
	mu            sync.Mutex
	n             int
	chats         []int64
	failTemporary bool
}

func (s *countingSender) SendMessageResult(ctx context.Context, chatID int64, text string) (int64, error) {
	_ = ctx
	_ = text
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	s.chats = append(s.chats, chatID)
	if s.failTemporary {
		return 0, errors.New("temporary timeout")
	}
	return int64(s.n), nil
}

func (s *countingSender) countChat(chatID int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, id := range s.chats {
		if id == chatID {
			n++
		}
	}
	return n
}

func fanoutLegalIncident(t *testing.T, store *postgres.Store, incidentID uuid.UUID, workerID string) postgres.FanoutResult {
	t.Helper()
	for i := 0; i < 100; i++ {
		res, ok, err := store.FanoutNextOutboxEvent(context.Background(), workerID)
		if err != nil {
			t.Fatalf("fanout: %v", err)
		}
		if ok && res.IncidentID == incidentID {
			return res
		}
		ob, oerr := store.GetOutboxByIncidentAndType(context.Background(), incidentID, domain.OutboxEventIncidentCreated)
		if oerr == nil && ob.Status == domain.OutboxStatusProcessed {
			n, cerr := store.CountTelegramDeliveriesByIncident(context.Background(), incidentID)
			if cerr != nil {
				t.Fatalf("count deliveries: %v", cerr)
			}
			return postgres.FanoutResult{OutboxID: ob.ID, IncidentID: incidentID, DeliveriesCreated: int(n)}
		}
		if !ok {
			time.Sleep(20 * time.Millisecond)
		}
	}
	t.Fatalf("gave up waiting for incident %s fanout", incidentID)
	return postgres.FanoutResult{}
}

func sendUntilUserDeliverySettled(t *testing.T, store *postgres.Store, worker *telegramsend.Worker, userID uuid.UUID, want string) error {
	t.Helper()
	for i := 0; i < 40; i++ {
		if _, err := worker.RunOnce(context.Background()); err != nil {
			return err
		}
		deliveries, err := store.ListTelegramDeliveriesByUser(context.Background(), userID)
		if err != nil {
			return err
		}
		for _, d := range deliveries {
			if d.Status == want {
				return nil
			}
		}
	}
	deliveries, _ := store.ListTelegramDeliveriesByUser(context.Background(), userID)
	t.Fatalf("user deliveries did not reach %s: %+v", want, deliveries)
	return nil
}

func uniqueTelegramID() int64 {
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

func drainLegalOutbox(t *testing.T, store *postgres.Store) {
	t.Helper()
	for i := 0; i < 200; i++ {
		_, ok, err := store.FanoutNextOutboxEvent(context.Background(), "legal-drain")
		if err != nil {
			t.Fatalf("drain outbox: %v", err)
		}
		if !ok {
			return
		}
	}
	t.Fatal("drain outbox: too many pending rows")
}

func drainLegalDeliveries(t *testing.T, store *postgres.Store) {
	t.Helper()
	tag, err := store.Pool().Exec(context.Background(), `
UPDATE telegram_notification_deliveries
SET status = 'cancelled',
    last_error = 'legal-test-drain',
    updated_at = now()
WHERE status IN ('pending', 'retry', 'sending')`)
	if err != nil {
		t.Fatalf("drain deliveries: %v", err)
	}
	_ = tag
}

func enqueueLegalOutbox(t *testing.T, store *postgres.Store, inc domain.Incident) error {
	t.Helper()
	return store.WithinTx(context.Background(), func(tx pgx.Tx) error {
		_, err := store.InsertIncidentCreatedOutbox(context.Background(), tx, inc)
		return err
	})
}

func insertLegalIncident(t *testing.T, store *postgres.Store, orgID, userID uuid.UUID, severity string) domain.Incident {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	dev, err := store.CreateDevice(context.Background(), domain.Device{
		ID: uuid.New(), OrganizationID: orgID, CreatedByUserID: &userID,
		Name: "legal-it", SensorID: "legal_" + uuid.NewString()[:8], Status: domain.DeviceActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	flowID := uuid.New()
	srcIP := netip.MustParseAddr("198.51.100.10")
	dstIP := netip.MustParseAddr("198.51.100.20")
	err = store.WithinTx(context.Background(), func(tx pgx.Tx) error {
		return store.InsertFlows(context.Background(), tx, []domain.Flow{{
			ID: flowID, BatchID: uuid.New(), SensorID: dev.SensorID, OrganizationID: orgID, DeviceID: dev.ID, ObservedAt: now,
			SrcIP: srcIP, DstIP: dstIP, SrcPort: 1, DstPort: 80, Protocol: "TCP",
			DurationMs: 1, TotalPackets: 1, TotalBytes: 1,
		}})
	})
	if err != nil {
		t.Fatalf("InsertFlows: %v", err)
	}
	devID := dev.ID
	inc := domain.Incident{
		ID: uuid.New(), FlowID: &flowID, OrganizationID: orgID, DeviceID: &devID, CreatedAt: now,
		SrcIP: srcIP, DstIP: dstIP,
		AttackClass: domain.AttackDDoS, Severity: severity, Status: domain.StatusOpen,
		MLConfidence: 0.9, AgentVerdict: "legal", RecommendedAction: "check",
		ContextSummary: json.RawMessage(`{}`),
	}
	if err := store.InsertIncident(context.Background(), nil, inc); err != nil {
		t.Fatalf("InsertIncident: %v", err)
	}
	return inc
}

func TestLegalModulePGExistingUserLoginWithoutReacceptance(t *testing.T) {
	store, cleanup := legalPG(t)
	defer cleanup()
	env := legalPGRouter(t, store)

	now := time.Now().UTC()
	login := uniqueLogin("legacy")
	hash, err := env.authSvc.HashPassword("password-15chars")
	if err != nil {
		t.Fatal(err)
	}
	user := domain.User{
		ID: uuid.New(), Name: "Legacy", Nickname: "Leg", Login: login,
		PasswordHash: hash, IsActive: true, CreatedAt: now, UpdatedAt: now,
	}
	if _, err := store.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}

	loginBody, _ := json.Marshal(map[string]string{"login": login, "password": "password-15chars"})
	lw := httptest.NewRecorder()
	env.router.ServeHTTP(lw, withOrigin(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))))
	if lw.Code != http.StatusOK {
		t.Fatalf("legacy login status=%d body=%s", lw.Code, lw.Body.String())
	}
	cookie := readSetCookie(lw, "ndr_session")
	st := getJSON(t, env.router, "/api/v1/legal/status", cookie)
	if st.Code != http.StatusOK {
		t.Fatalf("legacy status=%d body=%s", st.Code, st.Body.String())
	}
	var status struct {
		RequiresReacceptance bool `json:"requires_reacceptance"`
	}
	decodeData(t, st.Body.Bytes(), &status)
	if status.RequiresReacceptance {
		t.Fatal("existing users must not be blocked by current 1.0 edition")
	}
}
