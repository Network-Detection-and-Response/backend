package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	appauth "github.com/Network-Detection-and-Response/backend/internal/auth"
	"github.com/Network-Detection-and-Response/backend/internal/config"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	httpapi "github.com/Network-Detection-and-Response/backend/internal/http"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	authsvc "github.com/Network-Detection-and-Response/backend/internal/service/auth"
	legalsvc "github.com/Network-Detection-and-Response/backend/internal/service/legal"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const testOrigin = "http://127.0.0.1:5173"
const testCookieName = "ndr_session"

var (
	testPersonalOrgID  = uuid.MustParse("00000000-0000-4000-8000-000000000099")
	testLegacyDeviceID = uuid.MustParse("00000000-0000-4000-8000-000000000098")
)

func testTenantResolver() httpapi.TenantResolverAdapter {
	return httpapi.TenantResolverAdapter{
		ListFn: func(c *gin.Context, userID uuid.UUID) ([]domain.OrganizationMembership, []domain.Organization, error) {
			org := domain.Organization{
				ID: testPersonalOrgID, Name: "Test Org", Status: domain.OrgStatusActive, IsSystem: false,
			}
			mem := domain.OrganizationMembership{
				ID: uuid.New(), OrganizationID: testPersonalOrgID, UserID: userID,
				Role: domain.RoleOwner, Status: domain.MembershipActive,
			}
			return []domain.OrganizationMembership{mem}, []domain.Organization{org}, nil
		},
	}
}

type memDeviceKeyResolver struct{}

func (memDeviceKeyResolver) ResolveDeviceByAPIKeyID(ctx context.Context, keyID string) (domain.DeviceAPIKey, domain.Device, domain.Organization, error) {
	_ = ctx
	_ = keyID
	return domain.DeviceAPIKey{}, domain.Device{}, domain.Organization{}, pgx.ErrNoRows
}

func (memDeviceKeyResolver) TouchAPIKeyLastUsed(ctx context.Context, keyRowID uuid.UUID, now time.Time) error {
	_ = ctx
	_ = keyRowID
	_ = now
	return nil
}

func (memDeviceKeyResolver) GetLegacyDeviceForSensor(ctx context.Context, sensorID string) (domain.Device, domain.Organization, error) {
	_ = ctx
	org := domain.Organization{ID: testPersonalOrgID, Status: domain.OrgStatusActive}
	dev := domain.Device{
		ID: testLegacyDeviceID, OrganizationID: testPersonalOrgID,
		SensorID: sensorID, Status: domain.DeviceActive,
	}
	return dev, org, nil
}

func wireTestHTTPBase(deps *httpapi.Dependencies) {
	deps.TenantResolver = testTenantResolver()
	deps.DeviceKeyResolver = memDeviceKeyResolver{}
	deps.Config.SensorLegacyAuthEnabled = true
	if deps.Config.SensorAPIKey == "" {
		deps.Config.SensorAPIKey = "test-sensor-key"
	}
}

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

func attachMemoryLegal(t *testing.T, svc *authsvc.Service) *legalsvc.Service {
	t.Helper()
	ls := legalsvc.NewService(legalsvc.NewMemoryStore())
	if err := ls.Sync(context.Background()); err != nil {
		t.Fatalf("legal sync: %v", err)
	}
	svc.Legal = ls
	svc.RequireLegalAcceptance = true
	return ls
}

func testRegisterAcceptance() authsvc.RegisterAcceptance {
	accepted, version := legalsvc.MustCurrentRegisterAcceptance()
	return authsvc.RegisterAcceptance{AcceptedUserAgreement: accepted, UserAgreementVersion: version}
}

func testConsentBody() []byte {
	version, err := legalsvc.CurrentConsentVersion()
	if err != nil {
		panic(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"accepted_personal_data_consent": true,
		"personal_data_consent_version":  version,
	})
	return raw
}

func registerPayload(name, nickname, login, password string) map[string]any {
	accepted, version := legalsvc.MustCurrentRegisterAcceptance()
	return map[string]any{
		"name":                    name,
		"nickname":                nickname,
		"login":                   login,
		"password":                password,
		"accepted_user_agreement": accepted,
		"user_agreement_version":  version,
	}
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
	attachMemoryLegal(t, svc)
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
	result, fieldErrs, err := svc.Register(context.Background(), "Tester", "Test", uniqueLogin("sec"), "password-15chars", testRegisterAcceptance())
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
