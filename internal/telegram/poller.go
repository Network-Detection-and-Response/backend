package telegram

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Poller runs a single getUpdates long-polling loop for one Backend instance.
// Limitation: with multiple Backend replicas enable polling on exactly one replica.
type Poller struct {
	API           *API
	Handler       *Handler
	Log           *slog.Logger
	LongPollWait  time.Duration
	RetryBase     time.Duration
	MaxRetrySleep time.Duration

	started atomic.Bool
	wg      sync.WaitGroup
	cancel  context.CancelFunc
}

// PollerConfig configures long polling.
type PollerConfig struct {
	LongPollWait  time.Duration
	RetryBase     time.Duration
	MaxRetrySleep time.Duration
}

// NewPoller builds a poller. Call Start at most once per process.
func NewPoller(api *API, handler *Handler, log *slog.Logger, cfg PollerConfig) *Poller {
	if cfg.LongPollWait <= 0 {
		cfg.LongPollWait = 30 * time.Second
	}
	if cfg.RetryBase <= 0 {
		cfg.RetryBase = 2 * time.Second
	}
	if cfg.MaxRetrySleep <= 0 {
		cfg.MaxRetrySleep = 30 * time.Second
	}
	return &Poller{
		API:           api,
		Handler:       handler,
		Log:           log,
		LongPollWait:  cfg.LongPollWait,
		RetryBase:     cfg.RetryBase,
		MaxRetrySleep: cfg.MaxRetrySleep,
	}
}

// Start launches the polling goroutine. Subsequent calls are no-ops.
func (p *Poller) Start(parent context.Context) {
	if !p.started.CompareAndSwap(false, true) {
		if p.Log != nil {
			p.Log.Warn("telegram_poller_already_started")
		}
		return
	}
	ctx, cancel := context.WithCancel(parent)
	p.cancel = cancel
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.loop(ctx)
	}()
	if p.Log != nil {
		p.Log.Info("telegram_poller_started",
			"long_poll_wait", p.LongPollWait.String(),
			"note", "enable polling on a single Backend replica only",
		)
	}
}

// Shutdown cancels polling and waits until the goroutine exits or ctx ends.
func (p *Poller) Shutdown(ctx context.Context) {
	if p.cancel != nil {
		p.cancel()
	}
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		if p.Log != nil {
			p.Log.Info("telegram_poller_stopped")
		}
	case <-ctx.Done():
		if p.Log != nil {
			p.Log.Warn("telegram_poller_shutdown_timeout")
		}
	}
}

func (p *Poller) loop(ctx context.Context) {
	var offset int64
	failures := 0
	for {
		if ctx.Err() != nil {
			return
		}
		timeoutSec := int(p.LongPollWait.Seconds())
		if timeoutSec < 1 {
			timeoutSec = 1
		}
		updates, err := p.API.GetUpdates(ctx, offset, timeoutSec)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// HTTP client timeouts during long poll are expected; keep a short pause.
			failures++
			sleep := p.backoff(failures)
			if isTimeoutErr(err) {
				sleep = p.RetryBase
				failures = 0
			}
			if p.Log != nil {
				p.Log.Warn("telegram_getupdates_failed",
					"error", sanitizeAPIError(err),
					"retry_in", sleep.String(),
				)
			}
			if !sleepCtx(ctx, sleep) {
				return
			}
			continue
		}
		failures = 0
		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			if p.Handler != nil {
				p.Handler.HandleUpdate(ctx, upd)
			}
		}
	}
}

func (p *Poller) backoff(failures int) time.Duration {
	d := p.RetryBase
	for i := 1; i < failures && d < p.MaxRetrySleep; i++ {
		d *= 2
	}
	if d > p.MaxRetrySleep {
		d = p.MaxRetrySleep
	}
	return d
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func sanitizeAPIError(err error) string {
	if err == nil {
		return ""
	}
	if isTimeoutErr(err) {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	// err from our API layer is already redacted (no token / URL).
	return err.Error()
}
