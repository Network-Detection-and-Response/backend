package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	httpapi "github.com/Network-Detection-and-Response/backend/internal/http"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/Network-Detection-and-Response/backend/internal/secrets"
	devicesvc "github.com/Network-Detection-and-Response/backend/internal/service/devices"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type memDevicesStore struct {
	byToken map[string]postgres.ExchangeEnrollmentTokenResult
}

func newMemDevicesStore() *memDevicesStore {
	return &memDevicesStore{byToken: map[string]postgres.ExchangeEnrollmentTokenResult{}}
}

func (m *memDevicesStore) WithinTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	return fn(nil)
}

func (m *memDevicesStore) CreateDeviceTx(ctx context.Context, tx pgx.Tx, d domain.Device) (domain.Device, error) {
	return d, nil
}

func (m *memDevicesStore) CreateEnrollmentTokenTx(ctx context.Context, tx pgx.Tx, t domain.DeviceEnrollmentToken) (domain.DeviceEnrollmentToken, error) {
	return t, nil
}

func (m *memDevicesStore) ListDevicesByOrganization(ctx context.Context, orgID uuid.UUID) ([]domain.Device, error) {
	return nil, nil
}

func (m *memDevicesStore) GetDeviceByOrgAndID(ctx context.Context, orgID, deviceID uuid.UUID) (domain.Device, error) {
	return domain.Device{}, pgx.ErrNoRows
}

func (m *memDevicesStore) GetDeviceByOrgAndSensorID(ctx context.Context, orgID uuid.UUID, sensorID string) (domain.Device, error) {
	return domain.Device{}, pgx.ErrNoRows
}

func (m *memDevicesStore) HasActiveAPIKey(ctx context.Context, deviceID uuid.UUID) (bool, error) {
	return false, nil
}

func (m *memDevicesStore) GetActiveAPIKeyMeta(ctx context.Context, deviceID uuid.UUID) (domain.DeviceAPIKey, error) {
	return domain.DeviceAPIKey{}, pgx.ErrNoRows
}

func (m *memDevicesStore) RevokeDeviceFully(ctx context.Context, deviceID uuid.UUID, now time.Time) error {
	return nil
}

func (m *memDevicesStore) RevokePendingEnrollmentTokensTx(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, now time.Time) error {
	return nil
}

func (m *memDevicesStore) RotateDeviceAPIKey(ctx context.Context, deviceID, orgID uuid.UUID, actor *uuid.UUID, now time.Time) (string, domain.DeviceAPIKey, error) {
	return "", domain.DeviceAPIKey{}, pgx.ErrNoRows
}

func (m *memDevicesStore) ExchangeEnrollmentToken(ctx context.Context, rawToken string, expectedSensorID string, now time.Time) (postgres.ExchangeEnrollmentTokenResult, error) {
	_ = ctx
	_ = expectedSensorID
	_ = now
	res, ok := m.byToken[rawToken]
	if !ok {
		return postgres.ExchangeEnrollmentTokenResult{}, postgres.ErrEnrollmentInvalid
	}
	return res, nil
}

func (m *memDevicesStore) InsertSecurityAudit(ctx context.Context, e domain.SecurityAuditEntry) error {
	return nil
}

func (m *memDevicesStore) InsertSecurityAuditTx(ctx context.Context, tx pgx.Tx, e domain.SecurityAuditEntry) error {
	return nil
}

func enrollRouter(t *testing.T, store *memDevicesStore) http.Handler {
	t.Helper()
	cfg := testAuthConfig()
	deps := httpapi.Dependencies{
		Config:       cfg,
		DB:           dbOK{},
		FlowEnqueuer: &memQueue{},
		DeviceService: devicesvc.NewService(store, 10*time.Minute),
	}
	return httpapi.NewRouter(deps)
}

func TestDevicesEnrollSuccessShape(t *testing.T) {
	store := newMemDevicesStore()
	deviceID := uuid.New()
	validToken := secrets.EnrollmentTokenPrefix + "validtok"
	store.byToken[validToken] = postgres.ExchangeEnrollmentTokenResult{
		Device: domain.Device{
			ID: deviceID, OrganizationID: testPersonalOrgID, SensorID: "edge_sensor_1", Status: domain.DeviceActive,
		},
		OrganizationID: testPersonalOrgID,
		PlaintextKey:   "ndr_dev_testkey",
	}
	r := enrollRouter(t, store)

	body := bytes.NewBufferString(`{"enrollment_token":"` + validToken + `","sensor_id":"edge_sensor_1"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/devices/enroll", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var envelope struct {
		Data struct {
			DeviceID string `json:"device_id"`
			SensorID string `json:"sensor_id"`
			APIKey   string `json:"api_key"`
			Warning  string `json:"warning"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Data.DeviceID != deviceID.String() || envelope.Data.SensorID != "edge_sensor_1" {
		t.Fatalf("data=%+v", envelope.Data)
	}
	if envelope.Data.APIKey != "ndr_dev_testkey" || envelope.Data.Warning == "" {
		t.Fatalf("api_key/warning=%+v", envelope.Data)
	}
}

func TestDevicesEnrollInvalidTokenNotFound(t *testing.T) {
	r := enrollRouter(t, newMemDevicesStore())
	body := bytes.NewBufferString(`{"enrollment_token":"` + secrets.EnrollmentTokenPrefix + `missing","sensor_id":"s1"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/devices/enroll", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestDevicesEnrollBadPrefixNotFound(t *testing.T) {
	r := enrollRouter(t, newMemDevicesStore())
	body := bytes.NewBufferString(`{"enrollment_token":"not_a_real_token","sensor_id":"s1"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/devices/enroll", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}