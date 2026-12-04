package telegramfanout_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/Network-Detection-and-Response/backend/internal/service/telegramfanout"
	"github.com/google/uuid"
)

type memFanoutStore struct {
	mu      sync.Mutex
	queue   []postgres.FanoutResult
	failAt  map[int]error
	calls   atomic.Int32
	seenIDs map[uuid.UUID]int
}

func (m *memFanoutStore) FanoutNextOutboxEvent(ctx context.Context, workerID string) (postgres.FanoutResult, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := int(m.calls.Add(1))
	if err, ok := m.failAt[n]; ok {
		return postgres.FanoutResult{}, false, err
	}
	if len(m.queue) == 0 {
		return postgres.FanoutResult{}, false, nil
	}
	r := m.queue[0]
	m.queue = m.queue[1:]
	if m.seenIDs == nil {
		m.seenIDs = map[uuid.UUID]int{}
	}
	m.seenIDs[r.OutboxID]++
	return r, true, nil
}

func TestWorkerDisabledDoesNotStartLoop(t *testing.T) {
	w := telegramfanout.NewWorker(&memFanoutStore{}, nil, telegramfanout.Config{Enabled: false})
	w.Start(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	w.Shutdown(ctx)
}

func TestWorkerContinuesAfterSingleEventError(t *testing.T) {
	store := &memFanoutStore{
		queue: []postgres.FanoutResult{
			{OutboxID: uuid.New(), IncidentID: uuid.New(), DeliveriesCreated: 1},
		},
		failAt: map[int]error{1: errors.New("boom")},
	}
	w := telegramfanout.NewWorker(store, nil, telegramfanout.Config{
		Enabled:   true,
		BatchSize: 5,
	})
	processed, err := w.RunOnce(context.Background())
	if err == nil {
		t.Fatal("expected error from first event")
	}
	if processed != 1 {
		t.Fatalf("worker must continue after error; processed=%d", processed)
	}
}

func TestWorkerStopOnEmptyQueue(t *testing.T) {
	store := &memFanoutStore{
		queue: []postgres.FanoutResult{
			{OutboxID: uuid.New(), IncidentID: uuid.New()},
			{OutboxID: uuid.New(), IncidentID: uuid.New()},
		},
	}
	w := telegramfanout.NewWorker(store, nil, telegramfanout.Config{Enabled: true, BatchSize: 10})
	processed, err := w.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if processed != 2 {
		t.Fatalf("processed=%d want 2", processed)
	}
	processed, err = w.RunOnce(context.Background())
	if err != nil || processed != 0 {
		t.Fatalf("empty queue: processed=%d err=%v", processed, err)
	}
}
