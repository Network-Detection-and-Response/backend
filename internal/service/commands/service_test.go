package commands

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/google/uuid"
)

type memStore struct {
	byID  map[uuid.UUID]domain.SensorCommand
	byKey map[string]uuid.UUID
}

func newMem() *memStore {
	return &memStore{byID: map[uuid.UUID]domain.SensorCommand{}, byKey: map[string]uuid.UUID{}}
}

func (m *memStore) InsertSensorCommand(_ context.Context, cmd domain.SensorCommand, _ domain.SensorCommandAudit) error {
	if cmd.IdempotencyKey != "" {
		if _, ok := m.byKey[cmd.SensorID+"|"+cmd.IdempotencyKey]; ok {
			return postgres.ErrCommandIdempotentHit
		}
		m.byKey[cmd.SensorID+"|"+cmd.IdempotencyKey] = cmd.ID
	}
	m.byID[cmd.ID] = cmd
	return nil
}

func (m *memStore) GetSensorCommandByID(_ context.Context, id uuid.UUID) (domain.SensorCommand, error) {
	c, ok := m.byID[id]
	if !ok {
		return domain.SensorCommand{}, postgres.ErrCommandNotFound
	}
	return c, nil
}

func (m *memStore) GetSensorCommandByIdempotency(_ context.Context, sensorID, key string) (domain.SensorCommand, error) {
	id, ok := m.byKey[sensorID+"|"+key]
	if !ok {
		return domain.SensorCommand{}, postgres.ErrCommandNotFound
	}
	return m.byID[id], nil
}

func (m *memStore) ListPendingCommandsForSensor(_ context.Context, sensorID string, limit int, now time.Time) ([]domain.SensorCommand, error) {
	out := make([]domain.SensorCommand, 0)
	for _, c := range m.byID {
		if c.SensorID == sensorID && c.Status == domain.CommandStatusPending && now.Before(c.ExpiresAt) {
			out = append(out, c)
		}
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memStore) ListInFlightCommandsForSensor(_ context.Context, sensorID string, limit int, now time.Time) ([]domain.SensorCommand, error) {
	out := make([]domain.SensorCommand, 0)
	for _, c := range m.byID {
		if c.SensorID == sensorID && (c.Status == domain.CommandStatusAcked || c.Status == domain.CommandStatusRunning) && now.Before(c.ExpiresAt) {
			out = append(out, c)
		}
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memStore) AckSensorCommand(_ context.Context, id uuid.UUID, sensorID string, now time.Time, _ domain.SensorCommandAudit) (domain.SensorCommand, error) {
	c, ok := m.byID[id]
	if !ok || c.SensorID != sensorID {
		return domain.SensorCommand{}, postgres.ErrCommandNotFound
	}
	if err := domain.CanAckCommand(c.Status); err != nil {
		return c, postgres.ErrCommandConflict
	}
	if c.Status == domain.CommandStatusPending {
		c.Status = domain.CommandStatusAcked
		c.AcknowledgedAt = &now
		m.byID[id] = c
	}
	return c, nil
}

func (m *memStore) MarkSensorCommandRunning(_ context.Context, id uuid.UUID, sensorID string, now time.Time, _ domain.SensorCommandAudit) (domain.SensorCommand, error) {
	c, ok := m.byID[id]
	if !ok || c.SensorID != sensorID {
		return domain.SensorCommand{}, postgres.ErrCommandNotFound
	}
	if err := domain.CanMarkRunning(c.Status); err != nil {
		return c, postgres.ErrCommandConflict
	}
	c.Status = domain.CommandStatusRunning
	c.StartedAt = &now
	m.byID[id] = c
	return c, nil
}

func (m *memStore) CompleteSensorCommand(_ context.Context, id uuid.UUID, sensorID string, success bool, result json.RawMessage, errMsg string, now time.Time, _ domain.SensorCommandAudit) (domain.SensorCommand, error) {
	c, ok := m.byID[id]
	if !ok || c.SensorID != sensorID {
		return domain.SensorCommand{}, postgres.ErrCommandNotFound
	}
	target := domain.CommandStatusSucceeded
	if !success {
		target = domain.CommandStatusFailed
	}
	if domain.IsTerminalCommandStatus(c.Status) {
		if c.Status == target {
			return c, nil
		}
		return c, postgres.ErrCommandConflict
	}
	c.Status = target
	c.Result = result
	c.Error = errMsg
	c.CompletedAt = &now
	m.byID[id] = c
	return c, nil
}

func (m *memStore) CancelSensorCommand(_ context.Context, id uuid.UUID, now time.Time, _ domain.SensorCommandAudit) (domain.SensorCommand, error) {
	c, ok := m.byID[id]
	if !ok {
		return domain.SensorCommand{}, postgres.ErrCommandNotFound
	}
	if err := domain.CanCancelCommand(c.Status); err != nil {
		return c, postgres.ErrCommandConflict
	}
	c.Status = domain.CommandStatusCancelled
	c.CompletedAt = &now
	m.byID[id] = c
	return c, nil
}

func (m *memStore) ExpireDueCommands(_ context.Context, _ time.Time, _ int) (int, error) {
	return 0, nil
}

func TestCreatePollAckCompleteIdempotent(t *testing.T) {
	svc := New(newMem(), Config{})
	ctx := context.Background()
	uid := uuid.New()

	cmd, err := svc.Create(ctx, CreateInput{
		SensorID:       "sensor_local",
		CommandType:    domain.CommandTypePCAPCapture,
		Payload:        json.RawMessage(`{"duration_seconds":10,"max_bytes":1048576}`),
		IdempotencyKey: "idem-1",
		CreatedBy:      &uid,
	})
	if err != nil {
		t.Fatal(err)
	}

	again, err := svc.Create(ctx, CreateInput{
		SensorID:       "sensor_local",
		CommandType:    domain.CommandTypePCAPCapture,
		Payload:        json.RawMessage(`{"duration_seconds":10}`),
		IdempotencyKey: "idem-1",
		CreatedBy:      &uid,
	})
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != cmd.ID {
		t.Fatalf("idempotency failed: %s vs %s", again.ID, cmd.ID)
	}

	list, err := svc.PollForSensor(ctx, "sensor_local", 10, false)
	if err != nil || len(list) != 1 {
		t.Fatalf("poll: %v len=%d", err, len(list))
	}

	acked, err := svc.Ack(ctx, cmd.ID, "sensor_local")
	if err != nil || acked.Status != domain.CommandStatusAcked {
		t.Fatalf("ack: %+v %v", acked, err)
	}
	// re-ack
	if _, err := svc.Ack(ctx, cmd.ID, "sensor_local"); err != nil {
		t.Fatalf("re-ack: %v", err)
	}

	if _, err := svc.MarkRunning(ctx, cmd.ID, "sensor_local"); err != nil {
		t.Fatal(err)
	}
	done, err := svc.Complete(ctx, cmd.ID, "sensor_local", true, json.RawMessage(`{"ok":true}`), "")
	if err != nil || done.Status != domain.CommandStatusSucceeded {
		t.Fatalf("complete: %+v %v", done, err)
	}
	// idempotent complete
	if _, err := svc.Complete(ctx, cmd.ID, "sensor_local", true, json.RawMessage(`{"ok":true}`), ""); err != nil {
		t.Fatalf("re-complete: %v", err)
	}
}

func TestCancelPending(t *testing.T) {
	svc := New(newMem(), Config{})
	ctx := context.Background()
	cmd, err := svc.Create(ctx, CreateInput{
		SensorID:    "sensor_a",
		CommandType: domain.CommandTypeIsolateHost,
		Payload:     json.RawMessage(`{"target_ip":"10.0.0.5","mode":"dry_run","ttl_seconds":60}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	cancelled, err := svc.Cancel(ctx, cmd.ID)
	if err != nil || cancelled.Status != domain.CommandStatusCancelled {
		t.Fatalf("cancel: %+v %v", cancelled, err)
	}
}

func TestRejectUnknownTypeAndBadSensor(t *testing.T) {
	svc := New(newMem(), Config{})
	ctx := context.Background()
	if _, err := svc.Create(ctx, CreateInput{SensorID: "BAD", CommandType: domain.CommandTypePCAPCapture}); err == nil {
		t.Fatal("expected bad sensor_id")
	}
	if _, err := svc.Create(ctx, CreateInput{SensorID: "ok", CommandType: "shell"}); err == nil {
		t.Fatal("expected bad type")
	}
}

func TestWrongSensorCannotAck(t *testing.T) {
	svc := New(newMem(), Config{})
	ctx := context.Background()
	cmd, _ := svc.Create(ctx, CreateInput{
		SensorID: "sensor_a", CommandType: domain.CommandTypePCAPCapture,
		Payload: json.RawMessage(`{}`),
	})
	if _, err := svc.Ack(ctx, cmd.ID, "sensor_b"); err == nil {
		t.Fatal("expected not found for wrong sensor")
	}
}
