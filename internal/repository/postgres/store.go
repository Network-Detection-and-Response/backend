package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store groups PostgreSQL repositories that share a connection pool.
type Store struct {
	pool *pgxpool.Pool
	// FanoutInterrupt, when set, runs inside the fan-out TX after an outbox claim
	// and before deliveries are inserted. Used by integration tests to force rollback.
	FanoutInterrupt func(ctx context.Context) error
}

// NewStore wraps a pool.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Pool exposes the underlying pool (e.g. for readiness checks).
func (s *Store) Pool() *pgxpool.Pool {
	return s.pool
}

// WithinTx runs fn inside a transaction. On error the transaction is rolled back.
func (s *Store) WithinTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
