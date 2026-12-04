package telegramfanout

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/google/uuid"
)

// Store is the persistence surface required by the fan-out worker.
type Store interface {
	FanoutNextOutboxEvent(ctx context.Context, workerID string) (postgres.FanoutResult, bool, error)
}

// Config controls polling behaviour.
type Config struct {
	Enabled      bool
	PollInterval time.Duration
	BatchSize    int
	WorkerID     string
}

// Worker consumes incident_notification_outbox and creates per-user deliveries.
// It never calls Telegram SendMessage.
type Worker struct {
	Store Store
	Log   *slog.Logger
	Cfg   Config
	Now   func() time.Time

	started atomic.Bool
	wg      sync.WaitGroup
	cancel  context.CancelFunc
}

// NewWorker builds a fan-out worker with safe defaults.
func NewWorker(store Store, log *slog.Logger, cfg Config) *Worker {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 20
	}
	if cfg.WorkerID == "" {
		cfg.WorkerID = "fanout-" + uuid.NewString()[:8]
	}
	return &Worker{
		Store: store,
		Log:   log,
		Cfg:   cfg,
		Now:   func() time.Time { return time.Now().UTC() },
	}
}

// Start launches the polling loop. No-op when disabled or already started.
func (w *Worker) Start(parent context.Context) {
	if !w.Cfg.Enabled {
		if w.Log != nil {
			w.Log.Info("telegram_fanout_disabled")
		}
		return
	}
	if !w.started.CompareAndSwap(false, true) {
		if w.Log != nil {
			w.Log.Warn("telegram_fanout_already_started")
		}
		return
	}
	ctx, cancel := context.WithCancel(parent)
	w.cancel = cancel
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		w.loop(ctx)
	}()
	if w.Log != nil {
		w.Log.Info("telegram_fanout_started",
			"worker_id", w.Cfg.WorkerID,
			"poll_interval", w.Cfg.PollInterval.String(),
			"batch_size", w.Cfg.BatchSize,
		)
	}
}

// Shutdown cancels the loop and waits for exit or ctx timeout.
func (w *Worker) Shutdown(ctx context.Context) {
	if w.cancel != nil {
		w.cancel()
	}
	done := make(chan struct{})
	go func() {
		w.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		if w.Log != nil && w.Cfg.Enabled {
			w.Log.Info("telegram_fanout_stopped")
		}
	case <-ctx.Done():
		if w.Log != nil {
			w.Log.Warn("telegram_fanout_shutdown_timeout")
		}
	}
}

func (w *Worker) loop(ctx context.Context) {
	ticker := time.NewTicker(w.Cfg.PollInterval)
	defer ticker.Stop()
	for {
		w.runBatch(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// RunOnce processes up to BatchSize events (exported for tests/smoke).
func (w *Worker) RunOnce(ctx context.Context) (processed int, err error) {
	return w.runBatch(ctx)
}

func (w *Worker) runBatch(ctx context.Context) (processed int, err error) {
	if w.Store == nil {
		return 0, nil
	}
	for i := 0; i < w.Cfg.BatchSize; i++ {
		if ctx.Err() != nil {
			return processed, ctx.Err()
		}
		result, ok, ferr := w.Store.FanoutNextOutboxEvent(ctx, w.Cfg.WorkerID)
		if ferr != nil {
			if w.Log != nil {
				w.Log.Error("telegram_fanout_event_failed",
					"error", ferr.Error(),
					"worker_id", w.Cfg.WorkerID,
				)
			}
			// One event failure must not stop the worker; continue with others.
			err = ferr
			continue
		}
		if !ok {
			return processed, err
		}
		processed++
		if w.Log != nil {
			w.Log.Info("telegram_fanout_event_processed",
				"outbox_id", result.OutboxID.String(),
				"incident_id", result.IncidentID.String(),
				"deliveries_created", result.DeliveriesCreated,
				"worker_id", w.Cfg.WorkerID,
			)
		}
	}
	return processed, err
}
