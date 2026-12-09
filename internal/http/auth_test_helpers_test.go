package httpapi_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	appauth "github.com/Network-Detection-and-Response/backend/internal/auth"
	"github.com/Network-Detection-and-Response/backend/internal/config"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	authsvc "github.com/Network-Detection-and-Response/backend/internal/service/auth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const testOrigin = "http://127.0.0.1:5173"
const testCookieName = "ndr_session"

type memUserStore struct {
	users    map[string]domain.User
	byID     map[uuid.UUID]domain.User
	sessions map[string]domain.UserSession
}

func newMemUserStore() *memUserStore {
	return &memUserStore{
		users:    map[string]domain.User{},
		byID:     map[uuid.UUID]domain.User{},
		sessions: map[string]domain.UserSession{},
	}
}

func (m *memUserStore) CreateUser(ctx context.Context, user domain.User) (domain.User, error) {
	if _, ok := m.users[user.Login]; ok {
		return domain.User{}, postgres.ErrLoginTaken
	}
	m.users[user.Login] = user
	m.byID[user.ID] = user
	return user, nil
}

func (m *memUserStore) GetUserByNormalizedLogin(ctx context.Context, loginNormalized string) (domain.User, error) {
	u, ok := m.users[loginNormalized]
	if !ok {
		return domain.User{}, pgx.ErrNoRows
	}
	return u, nil
}

func (m *memUserStore) GetUserByID(ctx context.Context, id uuid.UUID) (domain.User, error) {
	u, ok := m.byID[id]
	if !ok {
		return domain.User{}, pgx.ErrNoRows
	}
	return u, nil
}

func (m *memUserStore) CreateSession(ctx context.Context, session domain.UserSession) (domain.UserSession, error) {
	m.sessions[string(session.TokenHash)] = session
	return session, nil
}

func (m *memUserStore) GetActiveSessionByTokenHash(ctx context.Context, tokenHash []byte, now time.Time) (domain.UserSession, error) {
	s, ok := m.sessions[string(tokenHash)]
	if !ok || !s.IsValid(now) {
		return domain.UserSession{}, pgx.ErrNoRows
	}
	return s, nil
}

func (m *memUserStore) RevokeSession(ctx context.Context, sessionID uuid.UUID, revokedAt time.Time) error {
	for k, s := range m.sessions {
		if s.ID == sessionID {
			s.RevokedAt = &revokedAt
			m.sessions[k] = s
			return nil
		}
	}
	return nil
}

func newTestAuthService(t *testing.T) *authsvc.Service {
	t.Helper()
	svc := authsvc.NewService(newMemUserStore(), time.Hour)
	svc.HashPassword = func(p string) (string, error) { return "hash:" + p, nil }
	svc.VerifyPassword = func(password, encodedHash string) error {
		if encodedHash == "hash:"+password {
			return nil
		}
		return appauth.ErrPasswordMismatch
	}
	return svc
}

func testAuthConfig() config.Config {
	return config.Config{
		SensorAPIKey:          "k",
		MaxBodyBytes:          1 << 20,
		MaxFlowsPerBatch:      100,
		CORSAllowedOrigins:    []string{testOrigin},
		SessionTTL:            time.Hour,
		AuthCookieSecure:      false,
		AuthCookieName:        testCookieName,
		AuthRateLimitRegister: 50,
		AuthRateLimitLogin:    50,
		AuthRateLimitWindow:   time.Minute,
		AttackWindow:          15 * time.Minute,
		TopologyMaxNodes:      500,
		TopologyMaxEdges:      1500,
		TopologyDefaultWindow: 15 * time.Minute,
	}
}

func registerSession(t *testing.T, svc *authsvc.Service) (rawToken string) {
	t.Helper()
	result, fieldErrs, err := svc.Register(context.Background(), "Tester", "Test", uniqueLogin("sec"), "password-15chars")
	if err != nil || len(fieldErrs) > 0 {
		t.Fatalf("register session: err=%v fields=%v", err, fieldErrs)
	}
	return result.RawToken
}

func withSessionCookie(req *http.Request, rawToken string) *http.Request {
	req.AddCookie(&http.Cookie{Name: testCookieName, Value: rawToken})
	return req
}

func withCSRFOrigin(req *http.Request) *http.Request {
	req.Header.Set("Origin", testOrigin)
	return req
}
