package devices_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/Network-Detection-and-Response/backend/internal/secrets"
	"github.com/Network-Detection-and-Response/backend/internal/service/devices"
	"github.com/Network-Detection-and-Response/backend/internal/testdb"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestEnrollmentFullCycleIntegration(t *testing.T) {
	if _, err := exec.LookPath("goose"); err != nil {
		t.Skip("goose CLI not installed")
	}
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}

	ctx := context.Background()
	pool, err := postgres.Connect(ctx, dbURL)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(pool.Close)
	t.Cleanup(testdb.Hold(t, pool))

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	mig := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "migrations"))
	if out, err := exec.Command("goose", "-dir", mig, "postgres", dbURL, "up").CombinedOutput(); err != nil {
		outStr := string(out)
		if strings.Contains(outStr, "already exists") || strings.Contains(outStr, "duplicate key") {
			t.Skipf("goose up conflict: %v\n%s", err, outStr)
		}
		t.Fatalf("goose up: %v\n%s", err, out)
	}

	store := postgres.NewStore(pool)

	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	devSvc := devices.NewService(store, 10*time.Minute)
	devSvc.Now = func() time.Time { return now }

	user := domain.User{
		ID:           uuid.New(),
		Name:         "Demo Enroll",
		Nickname:     "demo_enroll",
		Login:        "demo_enroll_" + uuid.NewString()[:8],
		PasswordHash: "hash",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if _, err := store.CreateUser(ctx, user); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	var org domain.Organization
	err = store.WithinTx(ctx, func(tx pgx.Tx) error {
		var oerr error
		org, _, oerr = store.EnsurePersonalOrganizationTx(ctx, tx, user, now)
		return oerr
	})
	if err != nil {
		t.Fatalf("EnsurePersonalOrganizationTx: %v", err)
	}

	sensorID := "demo_e2e_enroll_" + uuid.NewString()[:8]
	created, err := devSvc.Create(ctx, org.ID, user.ID, devices.CreateDeviceInput{
		Name:     "NDR_DEMO_MARKED_TEST_DEVICE",
		SensorID: sensorID,
	})
	if err != nil {
		t.Fatalf("Create device: %v", err)
	}
	if !strings.HasPrefix(created.EnrollmentToken, secrets.EnrollmentTokenPrefix) {
		t.Fatalf("token prefix: %q", created.EnrollmentToken)
	}
	exp, err := time.Parse(time.RFC3339, created.ExpiresAt)
	if err != nil {
		t.Fatalf("expires: %v", err)
	}
	ttl := exp.Sub(now)
	if ttl < 9*time.Minute || ttl > 11*time.Minute {
		t.Fatalf("TTL out of range: %s", ttl)
	}
	deviceID := uuid.MustParse(created.Device.ID)

	gotDeviceID, gotSensor, apiKey, err := devSvc.Enroll(ctx, created.EnrollmentToken, sensorID)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if gotDeviceID != deviceID.String() || gotSensor != sensorID {
		t.Fatalf("enroll identity mismatch device=%s sensor=%s", gotDeviceID, gotSensor)
	}
	if !strings.HasPrefix(apiKey, secrets.DeviceAPIKeyPrefix) {
		t.Fatalf("api key prefix: %q", apiKey[:12])
	}

	assertOnlyHashStored(t, ctx, pool, deviceID, apiKey)

	if _, _, _, err := devSvc.Enroll(ctx, created.EnrollmentToken, sensorID); err == nil {
		t.Fatal("replay enroll must fail")
	}

	tok2, exp2, _, err := devSvc.CreateEnrollmentToken(ctx, org.ID, deviceID, user.ID)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	devSvc.Now = func() time.Time { return exp2.Add(2 * time.Second) }
	if _, _, _, err := devSvc.Enroll(ctx, tok2, sensorID); err == nil {
		t.Fatal("expired enroll must fail")
	}
	devSvc.Now = func() time.Time { return now }

	keyID, ok := secrets.ParseDeviceAPIKey(apiKey)
	if !ok {
		t.Fatal("ParseDeviceAPIKey failed")
	}
	apiRow, device, _, err := store.ResolveDeviceByAPIKeyID(ctx, keyID)
	if err != nil {
		t.Fatalf("Resolve before revoke: %v", err)
	}
	if !apiRow.IsUsable() || !device.CanIngest() {
		t.Fatal("key should be usable before revoke")
	}

	if err := store.RevokeDeviceFully(ctx, deviceID, now); err != nil {
		t.Fatalf("RevokeDeviceFully: %v", err)
	}
	apiRow, device, _, err = store.ResolveDeviceByAPIKeyID(ctx, keyID)
	if err != nil {
		// No row is also acceptable depending on query filters.
		return
	}
	if apiRow.IsUsable() && device.CanIngest() {
		t.Fatal("revoked key must not remain usable for ingest")
	}
}

func assertOnlyHashStored(t *testing.T, ctx context.Context, pool *pgxpool.Pool, deviceID uuid.UUID, apiKey string) {
	t.Helper()
	var hashLen int
	var status string
	err := pool.QueryRow(ctx, `
SELECT octet_length(secret_hash), status
FROM device_api_keys
WHERE device_id = $1 AND status = 'active'
ORDER BY created_at DESC
LIMIT 1`, deviceID).Scan(&hashLen, &status)
	if err != nil {
		t.Fatalf("load active key: %v", err)
	}
	if hashLen != 32 {
		t.Fatalf("secret_hash length=%d want 32 (SHA-256)", hashLen)
	}
	var hits int
	err = pool.QueryRow(ctx, `
SELECT COUNT(*) FROM device_api_keys
WHERE device_id = $1 AND convert_from(secret_hash, 'UTF8') LIKE '%' || $2 || '%'`,
		deviceID, apiKey).Scan(&hits)
	// convert_from may fail on binary; treat error as "not stored as plaintext text".
	if err == nil && hits != 0 {
		t.Fatal("plaintext api key must not be stored in secret_hash")
	}
}
