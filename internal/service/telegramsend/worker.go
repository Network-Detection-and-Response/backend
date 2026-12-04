package telegramsend

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	tgbot "github.com/Network-Detection-and-Response/backend/internal/telegram"
	"github.com/google/uuid"
)

// Store is the persistence surface required by the personal send worker.
type Store interface {
	RecoverStaleSendingDeliveries(ctx context.Context, staleOlderThan time.Duration) (int64, error)
	ClaimNextTelegramDelivery(ctx context.Context) (domain.TelegramNotificationDelivery, bool, error)
	LoadDeliverySendContext(ctx context.Context, deliveryID uuid.UUID) (postgres.DeliverySendContext, error)
	MarkTelegramDeliverySent(ctx context.Context, id uuid.UUID, messageID int64) (bool, error)
	MarkTelegramDeliveryCancelled(ctx context.Context, id uuid.UUID, reason string) (bool, error)
	MarkTelegramDeliveryRetry(ctx context.Context, id uuid.UUID, attempts int, nextAttemptAt time.Time, lastError string) (bool, error)
	MarkTelegramDeliveryDead(ctx context.Context, id uuid.UUID, attempts int, lastError string) (bool, error)
	MarkTelegramLinkUnreachable(ctx context.Context, userID uuid.UUID, reason string) error
}

// Sender posts personal messages to Telegram Bot API.
type Sender interface {
	SendMessageResult(ctx context.Context, chatID int64, text string) (int64, error)
}

// Config controls polling and retry behaviour.
type Config struct {
	Enabled         bool
	PollInterval    time.Duration
	BatchSize       int
	StaleLockAfter  time.Duration
	MaxAttempts     int
	RetryMaxAge     time.Duration
	RetryBaseDelay  time.Duration
	HTTPTimeout     time.Duration
	WorkerID        string
}

// Worker claims telegram_notification_deliveries and sends personal alerts.
// Semantics are at-least-once: a network failure after Telegram accepted the message
// may produce a rare duplicate after restart (Telegram Bot API has no idempotency key).
type Worker struct {
	Store  Store
	Sender Sender
	Log    *slog.Logger
	Cfg    Config
	Now    func() time.Time

	started atomic.Bool
	wg      sync.WaitGroup
	cancel  context.CancelFunc
}

// NewWorker builds a send worker with safe defaults.
func NewWorker(store Store, sender Sender, log *slog.Logger, cfg Config) *Worker {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 20
	}
	if cfg.StaleLockAfter <= 0 {
		cfg.StaleLockAfter = 2 * time.Minute
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = domain.DefaultPersonalSendMaxAttempts
	}
	if cfg.RetryMaxAge <= 0 {
		cfg.RetryMaxAge = domain.DefaultPersonalSendRetryMaxAge
	}
	if cfg.RetryBaseDelay <= 0 {
		cfg.RetryBaseDelay = 500 * time.Millisecond
	}
	if cfg.WorkerID == "" {
		cfg.WorkerID = "send-" + uuid.NewString()[:8]
	}
	return &Worker{
		Store:  store,
		Sender: sender,
		Log:    log,
		Cfg:    cfg,
		Now:    func() time.Time { return time.Now().UTC() },
	}
}

// Start launches the polling loop. No-op when disabled or already started.
func (w *Worker) Start(parent context.Context) {
	if !w.Cfg.Enabled {
		if w.Log != nil {
			w.Log.Info("telegram_send_disabled")
		}
		return
	}
	if w.Sender == nil {
		if w.Log != nil {
			w.Log.Warn("telegram_send_skipped", "reason", "sender not configured")
		}
		return
	}
	if !w.started.CompareAndSwap(false, true) {
		if w.Log != nil {
			w.Log.Warn("telegram_send_already_started")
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
		w.Log.Info("telegram_send_started",
			"worker_id", w.Cfg.WorkerID,
			"poll_interval", w.Cfg.PollInterval.String(),
			"batch_size", w.Cfg.BatchSize,
			"max_attempts", w.Cfg.MaxAttempts,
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
			w.Log.Info("telegram_send_stopped")
		}
	case <-ctx.Done():
		if w.Log != nil {
			w.Log.Warn("telegram_send_shutdown_timeout")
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

// RunOnce processes up to BatchSize deliveries (exported for tests/smoke).
func (w *Worker) RunOnce(ctx context.Context) (processed int, err error) {
	return w.runBatch(ctx)
}

func (w *Worker) runBatch(ctx context.Context) (processed int, err error) {
	if w.Store == nil {
		return 0, nil
	}
	if _, rerr := w.Store.RecoverStaleSendingDeliveries(ctx, w.Cfg.StaleLockAfter); rerr != nil {
		if w.Log != nil {
			w.Log.Error("telegram_send_stale_recover_failed", "error", rerr.Error())
		}
		err = rerr
	}
	for i := 0; i < w.Cfg.BatchSize; i++ {
		if ctx.Err() != nil {
			return processed, ctx.Err()
		}
		ok, perr := w.processOne(ctx)
		if perr != nil {
			if w.Log != nil {
				w.Log.Error("telegram_send_delivery_failed",
					"error", perr.Error(),
					"worker_id", w.Cfg.WorkerID,
				)
			}
			err = perr
			continue
		}
		if !ok {
			return processed, err
		}
		processed++
	}
	return processed, err
}

func (w *Worker) processOne(ctx context.Context) (bool, error) {
	claimed, ok, err := w.Store.ClaimNextTelegramDelivery(ctx)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}

	// Transaction for claim is already committed — re-check with fresh data before HTTP.
	snap, err := w.Store.LoadDeliverySendContext(ctx, claimed.ID)
	if err != nil {
		_, _ = w.Store.MarkTelegramDeliveryRetry(ctx, claimed.ID, claimed.Attempts,
			w.Now().Add(w.Cfg.RetryBaseDelay), "temporary: failed to reload delivery context")
		return true, err
	}
	d := snap.Delivery

	if !domain.DeliverySendAllowed(d, snap.User.IsActive, snap.Link, snap.Settings, snap.Incident.Severity, snap.Incident.Status) {
		reason := domain.DeliveryCancelReason(d, snap.User.IsActive, snap.Link, snap.Settings, snap.Incident.Severity, snap.Incident.Status)
		if _, cerr := w.Store.MarkTelegramDeliveryCancelled(ctx, d.ID, reason); cerr != nil {
			return true, cerr
		}
		if w.Log != nil {
			w.Log.Info("telegram_send_cancelled",
				"delivery_id", d.ID.String(),
				"reason", reason,
			)
		}
		return true, nil
	}

	text := tgbot.FormatPersonalIncidentMessage(snap.Incident)
	msgID, sendErr := w.Sender.SendMessageResult(ctx, d.ChatID, text)
	if sendErr == nil {
		if _, merr := w.Store.MarkTelegramDeliverySent(ctx, d.ID, msgID); merr != nil {
			// Rare: Telegram accepted but DB finalize failed → at-least-once duplicate risk on reclaim.
			if w.Log != nil {
				w.Log.Error("telegram_send_mark_sent_failed",
					"delivery_id", d.ID.String(),
					"error", merr.Error(),
				)
			}
			return true, merr
		}
		if w.Log != nil {
			w.Log.Info("telegram_send_sent",
				"delivery_id", d.ID.String(),
				"incident_id", d.IncidentID.String(),
				"user_id", d.UserID.String(),
			)
		}
		return true, nil
	}

	return true, w.handleSendError(ctx, d, sendErr)
}

func (w *Worker) handleSendError(ctx context.Context, d domain.TelegramNotificationDelivery, sendErr error) error {
	temporary, retryAfter, diagnostic := tgbot.ClassifySendError(sendErr)
	attempts := d.Attempts + 1
	now := w.Now()

	if !temporary {
		if tgbot.MarksUnreachableLink(sendErr) {
			_ = w.Store.MarkTelegramLinkUnreachable(ctx, d.UserID, diagnostic)
		}
		if _, err := w.Store.MarkTelegramDeliveryDead(ctx, d.ID, attempts, diagnostic); err != nil {
			return err
		}
		if w.Log != nil {
			w.Log.Warn("telegram_send_dead",
				"delivery_id", d.ID.String(),
				"attempts", attempts,
				"error", diagnostic,
			)
		}
		return nil
	}

	if domain.PersonalSendRetryExhausted(attempts, w.Cfg.MaxAttempts, d.CreatedAt, now, w.Cfg.RetryMaxAge) {
		if _, err := w.Store.MarkTelegramDeliveryDead(ctx, d.ID, attempts, "dead: retry exhausted: "+diagnostic); err != nil {
			return err
		}
		if w.Log != nil {
			w.Log.Warn("telegram_send_retry_exhausted",
				"delivery_id", d.ID.String(),
				"attempts", attempts,
			)
		}
		return nil
	}

	delay := domain.PersonalSendBackoff(w.Cfg.RetryBaseDelay, attempts)
	if retryAfter > delay {
		delay = retryAfter
	}
	next := now.Add(delay)
	if _, err := w.Store.MarkTelegramDeliveryRetry(ctx, d.ID, attempts, next, diagnostic); err != nil {
		return err
	}
	if w.Log != nil {
		w.Log.Info("telegram_send_retry_scheduled",
			"delivery_id", d.ID.String(),
			"attempts", attempts,
			"next_attempt_at", next.Format(time.RFC3339),
			"error", diagnostic,
		)
	}
	return nil
}
