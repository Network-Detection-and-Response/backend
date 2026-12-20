package testdb

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Shared integration tests use one DATABASE_URL. Serialize them so parallel
// `go test ./...` packages cannot claim, drain, or cancel each other's rows.
const lockKey int64 = 0x4E445254 // NDRT

// Hold acquires a session-level advisory lock for the duration of the test.
// The returned function releases the lock and must run before the pool closes.
func Hold(t *testing.T, pool *pgxpool.Pool) func() {
	t.Helper()
	if pool == nil {
		t.Fatal("testdb.Hold: pool is nil")
	}
	ctx := context.Background()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("testdb.Hold acquire: %v", err)
	}
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", lockKey); err != nil {
		conn.Release()
		t.Fatalf("testdb.Hold lock: %v", err)
	}
	released := false
	return func() {
		if released {
			return
		}
		released = true
		_, _ = conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", lockKey)
		conn.Release()
	}
}
