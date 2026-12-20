package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	appauth "github.com/Network-Detection-and-Response/backend/internal/auth"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	httpapi "github.com/Network-Detection-and-Response/backend/internal/http"
	"github.com/Network-Detection-and-Response/backend/internal/legal"
	authsvc "github.com/Network-Detection-and-Response/backend/internal/service/auth"
	legalsvc "github.com/Network-Detection-and-Response/backend/internal/service/legal"
	"github.com/google/uuid"
)

func legalTestRouter(t *testing.T) (http.Handler, *authsvc.Service, *legalsvc.MemoryStore, *legalsvc.Service) {
	t.Helper()
	cfg := testAuthConfig()
	users := newMemUserStore()
	authSvc := authsvc.NewService(users, time.Hour)
	authSvc.HashPassword = func(p string) (string, error) { return "hash:" + p, nil }
	authSvc.VerifyPassword = func(password, encodedHash string) error {
		if encodedHash == "hash:"+password {
			return nil
		}
		return appauth.ErrPasswordMismatch
	}
	mem := legalsvc.NewMemoryStore()
	legalSvc := legalsvc.NewService(mem)
	if err := legalSvc.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	authSvc.Legal = legalSvc
	authSvc.RequireLegalAcceptance = true
	legalSvc.AcceptanceRequired = true
	deps := httpapi.Dependencies{
		Config:       cfg,
		DB:           dbOK{},
		FlowEnqueuer: &memQueue{},
		AuthService:  authSvc,
		LegalService: legalSvc,
	}
	wireTestHTTPBase(&deps)
	return httpapi.NewRouter(deps), authSvc, mem, legalSvc
}

func postRegister(t *testing.T, r http.Handler, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := withOrigin(httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(raw)))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestLegalDocumentsArePublic(t *testing.T) {
	r, _, _, _ := legalTestRouter(t)
	for _, path := range []string{
		"/api/v1/legal/current",
		"/api/v1/legal/documents/user_agreement",
		"/api/v1/legal/documents/privacy_policy",
		"/api/v1/legal/documents/personal_data_consent",
		"/api/v1/legal/documents/terms",
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, w.Code, w.Body.String())
		}
	}
}

func TestRegisterRejectedWithoutAgreement(t *testing.T) {
	r, _, mem, _ := legalTestRouter(t)
	w := postRegister(t, r, map[string]any{
		"name": "Ann", "nickname": "Ann", "login": uniqueLogin("noacc"), "password": "password-15chars",
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if len(mem.Acceptances()) != 0 {
		t.Fatal("acceptance must not be stored")
	}
}

func TestRegisterRejectedUnknownAndOutdatedVersion(t *testing.T) {
	r, _, _, _ := legalTestRouter(t)
	unknown := postRegister(t, r, map[string]any{
		"name": "Ann", "nickname": "Ann", "login": uniqueLogin("unk"), "password": "password-15chars",
		"accepted_user_agreement": true, "user_agreement_version": "9.9",
	})
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown status=%d body=%s", unknown.Code, unknown.Body.String())
	}

	r2, _, mem, _ := legalTestRouter(t)
	mem.SeedHistoricalEdition(domain.LegalDocumentEdition{
		ID: uuid.New(), DocumentType: legal.TypeUserAgreement, Version: "0.9", Title: "old",
		Content: "old-text", ContentSHA256: legal.SHA256Hex([]byte("old-text")),
		EffectiveAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	outdated := postRegister(t, r2, map[string]any{
		"name": "Ann", "nickname": "Ann", "login": uniqueLogin("old"), "password": "password-15chars",
		"accepted_user_agreement": true, "user_agreement_version": "0.9",
	})
	if outdated.Code != http.StatusBadRequest {
		t.Fatalf("outdated status=%d body=%s", outdated.Code, outdated.Body.String())
	}
}

func TestRegisterAcceptedCurrentVersionStoresHash(t *testing.T) {
	r, _, mem, _ := legalTestRouter(t)
	login := uniqueLogin("okacc")
	w := postRegister(t, r, registerPayload("Ann", "Ann", login, "password-15chars"))
	if w.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	acc := mem.Acceptances()
	if len(acc) != 1 {
		t.Fatalf("acceptances=%d", len(acc))
	}
	ua, err := legal.Current(legal.TypeUserAgreement)
	if err != nil {
		t.Fatal(err)
	}
	if acc[0].DocumentVersion != ua.Version || acc[0].DocumentContentHash != ua.ContentSHA256 {
		t.Fatalf("stored acceptance mismatch: %+v want hash %s", acc[0], ua.ContentSHA256)
	}
	if acc[0].ConfirmationMethod != legal.MethodRegistrationCheckbox {
		t.Fatalf("method=%s", acc[0].ConfirmationMethod)
	}

	// Direct API without acceptance still rejected.
	bypass := postRegister(t, r, map[string]any{
		"name": "Eve", "nickname": "Eve", "login": uniqueLogin("byp"), "password": "password-15chars",
		"accepted_user_agreement": false, "user_agreement_version": ua.Version,
	})
	if bypass.Code != http.StatusBadRequest {
		t.Fatalf("bypass status=%d", bypass.Code)
	}
}

func TestRegisterDuplicateDoesNotCreateSecondUserAcceptance(t *testing.T) {
	r, _, mem, _ := legalTestRouter(t)
	login := uniqueLogin("dup")
	body := registerPayload("Ann", "Ann", login, "password-15chars")
	if w := postRegister(t, r, body); w.Code != http.StatusCreated {
		t.Fatalf("first status=%d body=%s", w.Code, w.Body.String())
	}
	if w := postRegister(t, r, body); w.Code != http.StatusConflict {
		t.Fatalf("dup status=%d body=%s", w.Code, w.Body.String())
	}
	if len(mem.Acceptances()) != 1 {
		t.Fatalf("want 1 acceptance, got %d", len(mem.Acceptances()))
	}
}

func TestExistingAccountLoginWithoutReacceptance(t *testing.T) {
	r, authSvc, _, _ := legalTestRouter(t)
	users := authSvc.Store.(*memUserStore)
	now := time.Now().UTC()
	login := uniqueLogin("legacy")
	u := domain.User{
		ID: uuid.New(), Name: "Legacy", Nickname: "Leg", Login: login,
		PasswordHash: "hash:password-15chars", IsActive: true, CreatedAt: now, UpdatedAt: now,
	}
	if _, err := users.CreateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"login": login, "password": "password-15chars"})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, withOrigin(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(raw))))
	if w.Code != http.StatusOK {
		t.Fatalf("legacy login status=%d body=%s", w.Code, w.Body.String())
	}
	cookie := readSetCookie(w, testCookieName)
	stReq := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/legal/status", nil), cookie)
	stW := httptest.NewRecorder()
	r.ServeHTTP(stW, stReq)
	if stW.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", stW.Code, stW.Body.String())
	}
	var st struct {
		RequiresReacceptance bool `json:"requires_reacceptance"`
	}
	decodeData(t, stW.Body.Bytes(), &st)
	if st.RequiresReacceptance {
		t.Fatal("existing users must not be blocked by v1.0")
	}
}

func TestReacceptNewVersionIsRecordedSeparately(t *testing.T) {
	r, _, mem, legalSvc := legalTestRouter(t)
	login := uniqueLogin("re")
	w := postRegister(t, r, registerPayload("Ann", "Ann", login, "password-15chars"))
	if w.Code != http.StatusCreated {
		t.Fatalf("register status=%d", w.Code)
	}
	cookie := readSetCookie(w, testCookieName)

	ua, _ := legal.Current(legal.TypeUserAgreement)
	newContent := ua.Content + "\n\n<!-- revision 1.1 -->\n"
	docs, _ := legal.Load()
	updated := make([]legal.Document, 0, len(docs))
	for _, d := range docs {
		if d.Type == legal.TypeUserAgreement {
			d.Version = "1.1"
			d.Content = newContent
			d.ContentSHA256 = legal.SHA256Hex([]byte(newContent))
			d.RequiresReacceptance = true
		}
		updated = append(updated, d)
	}
	if err := mem.SyncLegalCatalog(context.Background(), updated); err != nil {
		t.Fatal(err)
	}

	stReq := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/legal/status", nil), cookie)
	stW := httptest.NewRecorder()
	r.ServeHTTP(stW, stReq)
	var st struct {
		RequiresReacceptance bool   `json:"requires_reacceptance"`
		UserAgreementVersion string `json:"user_agreement_version"`
	}
	decodeData(t, stW.Body.Bytes(), &st)
	if !st.RequiresReacceptance || st.UserAgreementVersion != "1.1" {
		t.Fatalf("expected reacceptance for 1.1: %+v", st)
	}

	body, _ := json.Marshal(map[string]any{"accepted": true, "user_agreement_version": "1.1"})
	accReq := withCSRFOrigin(withSessionCookie(httptest.NewRequest(http.MethodPost, "/api/v1/legal/accept", bytes.NewReader(body)), cookie))
	accReq.Header.Set("Content-Type", "application/json")
	accW := httptest.NewRecorder()
	r.ServeHTTP(accW, accReq)
	if accW.Code != http.StatusOK {
		t.Fatalf("reaccept status=%d body=%s", accW.Code, accW.Body.String())
	}
	if len(mem.Acceptances()) != 2 {
		t.Fatalf("history must keep both editions, got %d", len(mem.Acceptances()))
	}
	_ = legalSvc
}

func TestTelegramLinkRequiresSeparateConsent(t *testing.T) {
	r, authSvc, _, _ := telegramTestRouter(t, "ndr_bot")
	token := registerSession(t, authSvc)
	req := withCSRFOrigin(withSessionCookie(
		httptest.NewRequest(http.MethodPost, "/api/v1/telegram/link-token", bytes.NewReader([]byte("{}"))),
		token,
	))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestLegalAcceptanceIntegration(t *testing.T) {
	store, cleanup := authTestDB(t)
	defer cleanup()
	r := authRouter(t, store, 50, 50)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/legal/documents/user_agreement", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("public document status=%d body=%s", w.Code, w.Body.String())
	}

	denied := postRegister(t, r, map[string]any{
		"name": "Int", "nickname": "Int", "login": uniqueLogin("deny"), "password": "password-15chars",
	})
	if denied.Code != http.StatusBadRequest {
		t.Fatalf("deny status=%d body=%s", denied.Code, denied.Body.String())
	}

	login := uniqueLogin("okint")
	created := postRegister(t, r, registerPayload("Int", "Int", login, "password-15chars"))
	if created.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", created.Code, created.Body.String())
	}
	cookie := readSetCookie(created, "ndr_session")
	if cookie == "" {
		t.Fatal("missing cookie")
	}

	var userID uuid.UUID
	if err := store.Pool().QueryRow(context.Background(), `SELECT id FROM users WHERE login_normalized=$1`, login).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	history, err := store.ListLegalAcceptancesByUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 {
		t.Fatalf("want 1 acceptance, got %d", len(history))
	}
	ua, _ := legal.Current(legal.TypeUserAgreement)
	if history[0].DocumentContentHash != ua.ContentSHA256 {
		t.Fatal("stored hash does not match current edition")
	}

	loginBody, _ := json.Marshal(map[string]string{"login": login, "password": "password-15chars"})
	lw := httptest.NewRecorder()
	r.ServeHTTP(lw, withOrigin(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))))
	if lw.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", lw.Code, lw.Body.String())
	}
}
