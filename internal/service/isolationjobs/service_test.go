package isolationjobs

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	cmdsvc "github.com/Network-Detection-and-Response/backend/internal/service/commands"
	"github.com/google/uuid"
)

type fakeCommands struct {
	created []cmdsvc.CreateInput
	cmds    map[uuid.UUID]domain.SensorCommand
}

func (f *fakeCommands) Create(_ context.Context, in cmdsvc.CreateInput) (domain.SensorCommand, error) {
	id := uuid.New()
	cmd := domain.SensorCommand{
		ID: id, SensorID: in.SensorID, CommandType: in.CommandType,
		Payload: in.Payload, Status: domain.CommandStatusPending,
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(5 * time.Minute),
	}
	if f.cmds == nil {
		f.cmds = map[uuid.UUID]domain.SensorCommand{}
	}
	f.cmds[id] = cmd
	f.created = append(f.created, in)
	return cmd, nil
}

func (f *fakeCommands) Cancel(_ context.Context, id uuid.UUID) (domain.SensorCommand, error) {
	c := f.cmds[id]
	c.Status = domain.CommandStatusCancelled
	f.cmds[id] = c
	return c, nil
}

func (f *fakeCommands) Get(_ context.Context, id uuid.UUID) (domain.SensorCommand, error) {
	c, ok := f.cmds[id]
	if !ok {
		return domain.SensorCommand{}, cmdsvc.ErrNotFound
	}
	return c, nil
}

type fakeIsoStore struct {
	byID  map[uuid.UUID]domain.IsolationAction
	byCmd map[uuid.UUID]domain.IsolationAction
}

func (s *fakeIsoStore) InsertIsolationAction(_ context.Context, a domain.IsolationAction) error {
	if s.byID == nil {
		s.byID = map[uuid.UUID]domain.IsolationAction{}
		s.byCmd = map[uuid.UUID]domain.IsolationAction{}
	}
	s.byID[a.ID] = a
	s.byCmd[a.CommandID] = a
	return nil
}

func (s *fakeIsoStore) GetIsolationActionByID(_ context.Context, id uuid.UUID) (domain.IsolationAction, error) {
	a, ok := s.byID[id]
	if !ok {
		return domain.IsolationAction{}, postgres.ErrIsolationActionNotFound
	}
	return a, nil
}

func (s *fakeIsoStore) GetIsolationActionByCommandID(_ context.Context, commandID uuid.UUID) (domain.IsolationAction, error) {
	a, ok := s.byCmd[commandID]
	if !ok {
		return domain.IsolationAction{}, postgres.ErrIsolationActionNotFound
	}
	return a, nil
}

func (s *fakeIsoStore) UpdateIsolationActionStatus(_ context.Context, id uuid.UUID, status string, result json.RawMessage, cancelledAt *time.Time) error {
	a := s.byID[id]
	a.Status = status
	if result != nil {
		a.Result = result
	}
	a.CancelledAt = cancelledAt
	s.byID[id] = a
	s.byCmd[a.CommandID] = a
	return nil
}

func TestDryRunDefaultAndEnforceBlocked(t *testing.T) {
	svc := New(&fakeCommands{}, &fakeIsoStore{}, Config{EnforceEnabled: false})
	ctx := context.Background()

	res, err := svc.Request(ctx, RequestInput{
		SensorID: "sensor_local",
		TargetIP: "10.0.0.50",
		Action:   domain.IsolationActionIsolate,
		Mode:     domain.IsolationModeDryRun,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action.Mode != domain.IsolationModeDryRun {
		t.Fatalf("mode=%s", res.Action.Mode)
	}

	_, err = svc.Request(ctx, RequestInput{
		SensorID:     "sensor_local",
		TargetIP:     "10.0.0.50",
		Mode:         domain.IsolationModeEnforce,
		ConfirmToken: "ISOLATE",
	})
	if err == nil {
		t.Fatal("enforce must be rejected when disabled")
	}
}

func TestProtectedIPRejected(t *testing.T) {
	svc := New(&fakeCommands{}, &fakeIsoStore{}, Config{
		ProtectedIPs: []net.IP{net.ParseIP("10.0.0.1")},
	})
	_, err := svc.Request(context.Background(), RequestInput{
		SensorID: "sensor_local",
		TargetIP: "10.0.0.1",
		Mode:     domain.IsolationModeDryRun,
	})
	if err == nil {
		t.Fatal("expected forbidden")
	}
	_, err = svc.Request(context.Background(), RequestInput{
		SensorID: "sensor_local",
		TargetIP: "127.0.0.1",
		Mode:     domain.IsolationModeDryRun,
	})
	if err == nil {
		t.Fatal("loopback must be protected")
	}
}

func TestEnforceRequiresConfirm(t *testing.T) {
	svc := New(&fakeCommands{}, &fakeIsoStore{}, Config{EnforceEnabled: true})
	_, err := svc.Request(context.Background(), RequestInput{
		SensorID: "sensor_local",
		TargetIP: "10.0.0.9",
		Mode:     domain.IsolationModeEnforce,
	})
	if err == nil {
		t.Fatal("missing confirm_token")
	}
	res, err := svc.Request(context.Background(), RequestInput{
		SensorID:     "sensor_local",
		TargetIP:     "10.0.0.9",
		Mode:         domain.IsolationModeEnforce,
		ConfirmToken: "ISOLATE",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action.Mode != domain.IsolationModeEnforce {
		t.Fatal(res.Action.Mode)
	}
}
