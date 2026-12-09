package commands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/google/uuid"
)

var (
	ErrValidation = errors.New("command validation error")
	ErrNotFound   = errors.New("command not found")
	ErrConflict   = errors.New("command conflict")
)

var sensorIDPattern = regexp.MustCompile(`^[a-z0-9_][a-z0-9_\-]{0,63}$`)

// Store is the persistence port for the command plane.
type Store interface {
	InsertSensorCommand(ctx context.Context, cmd domain.SensorCommand, audit domain.SensorCommandAudit) error
	GetSensorCommandByID(ctx context.Context, id uuid.UUID) (domain.SensorCommand, error)
	GetSensorCommandByIdempotency(ctx context.Context, sensorID, key string) (domain.SensorCommand, error)
	ListPendingCommandsForSensor(ctx context.Context, sensorID string, limit int, now time.Time) ([]domain.SensorCommand, error)
	ListInFlightCommandsForSensor(ctx context.Context, sensorID string, limit int, now time.Time) ([]domain.SensorCommand, error)
	AckSensorCommand(ctx context.Context, id uuid.UUID, sensorID string, now time.Time, audit domain.SensorCommandAudit) (domain.SensorCommand, error)
	MarkSensorCommandRunning(ctx context.Context, id uuid.UUID, sensorID string, now time.Time, audit domain.SensorCommandAudit) (domain.SensorCommand, error)
	CompleteSensorCommand(ctx context.Context, id uuid.UUID, sensorID string, success bool, result json.RawMessage, errMsg string, now time.Time, audit domain.SensorCommandAudit) (domain.SensorCommand, error)
	CancelSensorCommand(ctx context.Context, id uuid.UUID, now time.Time, audit domain.SensorCommandAudit) (domain.SensorCommand, error)
	ExpireDueCommands(ctx context.Context, now time.Time, limit int) (int, error)
}

// Service implements the command plane.
type Service struct {
	store          Store
	defaultTTL     time.Duration
	maxTTL         time.Duration
	now            func() time.Time
}

// Config for command plane defaults.
type Config struct {
	DefaultTTL time.Duration
	MaxTTL     time.Duration
}

// New creates a command plane service.
func New(store Store, cfg Config) *Service {
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 5 * time.Minute
	}
	if cfg.MaxTTL <= 0 {
		cfg.MaxTTL = 30 * time.Minute
	}
	return &Service{
		store:      store,
		defaultTTL: cfg.DefaultTTL,
		maxTTL:     cfg.MaxTTL,
		now:        func() time.Time { return time.Now().UTC() },
	}
}

// CreateInput is operator-facing create request.
type CreateInput struct {
	SensorID        string
	CommandType     string
	Payload         json.RawMessage
	TTL             time.Duration
	IdempotencyKey  string
	CreatedBy       *uuid.UUID
	RelatedIncident *uuid.UUID
	RelatedNodeID   string
}

// Create registers a new pending command (or returns existing on idempotency hit).
func (s *Service) Create(ctx context.Context, in CreateInput) (domain.SensorCommand, error) {
	sensorID := strings.TrimSpace(in.SensorID)
	if !sensorIDPattern.MatchString(sensorID) {
		return domain.SensorCommand{}, fmt.Errorf("%w: invalid sensor_id", ErrValidation)
	}
	if _, ok := domain.ValidCommandTypes[in.CommandType]; !ok {
		return domain.SensorCommand{}, fmt.Errorf("%w: unsupported command_type", ErrValidation)
	}
	if in.Payload == nil {
		in.Payload = json.RawMessage(`{}`)
	}
	if !json.Valid(in.Payload) {
		return domain.SensorCommand{}, fmt.Errorf("%w: payload must be JSON", ErrValidation)
	}

	ttl := in.TTL
	if ttl <= 0 {
		ttl = s.defaultTTL
	}
	if ttl > s.maxTTL {
		ttl = s.maxTTL
	}

	now := s.now()
	key := strings.TrimSpace(in.IdempotencyKey)
	if key != "" {
		existing, err := s.store.GetSensorCommandByIdempotency(ctx, sensorID, key)
		if err == nil {
			return existing, nil
		}
		if !errors.Is(err, postgres.ErrCommandNotFound) {
			return domain.SensorCommand{}, err
		}
	}

	cmd := domain.SensorCommand{
		ID:              uuid.New(),
		SensorID:        sensorID,
		CommandType:     in.CommandType,
		Payload:         in.Payload,
		Status:          domain.CommandStatusPending,
		CreatedBy:       in.CreatedBy,
		CreatedAt:       now,
		ExpiresAt:       now.Add(ttl),
		IdempotencyKey:  key,
		RelatedIncident: in.RelatedIncident,
		RelatedNodeID:   strings.TrimSpace(in.RelatedNodeID),
	}
	audit := domain.SensorCommandAudit{
		ID:        uuid.New(),
		CommandID: cmd.ID,
		EventType: "created",
		Actor:     domain.CommandActorOperator,
		Details:   json.RawMessage(`{"source":"api"}`),
		CreatedAt: now,
	}
	if err := s.store.InsertSensorCommand(ctx, cmd, audit); err != nil {
		if errors.Is(err, postgres.ErrCommandIdempotentHit) && key != "" {
			return s.store.GetSensorCommandByIdempotency(ctx, sensorID, key)
		}
		return domain.SensorCommand{}, err
	}
	return cmd, nil
}

// Get returns a command by id.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (domain.SensorCommand, error) {
	cmd, err := s.store.GetSensorCommandByID(ctx, id)
	if err != nil {
		if isNoRows(err) {
			return domain.SensorCommand{}, ErrNotFound
		}
		return domain.SensorCommand{}, err
	}
	return cmd, nil
}

func isNoRows(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, postgres.ErrCommandNotFound) {
		return true
	}
	return strings.Contains(err.Error(), "no rows")
}

// PollForSensor returns pending (+ optional in-flight for resume).
func (s *Service) PollForSensor(ctx context.Context, sensorID string, limit int, includeInFlight bool) ([]domain.SensorCommand, error) {
	sensorID = strings.TrimSpace(sensorID)
	if !sensorIDPattern.MatchString(sensorID) {
		return nil, fmt.Errorf("%w: invalid sensor_id", ErrValidation)
	}
	_, _ = s.store.ExpireDueCommands(ctx, s.now(), 50)

	pending, err := s.store.ListPendingCommandsForSensor(ctx, sensorID, limit, s.now())
	if err != nil {
		return nil, err
	}
	if !includeInFlight {
		return pending, nil
	}
	inflight, err := s.store.ListInFlightCommandsForSensor(ctx, sensorID, limit, s.now())
	if err != nil {
		return nil, err
	}
	return append(pending, inflight...), nil
}

// Ack records sensor acknowledgment.
func (s *Service) Ack(ctx context.Context, id uuid.UUID, sensorID string) (domain.SensorCommand, error) {
	sensorID = strings.TrimSpace(sensorID)
	audit := domain.SensorCommandAudit{
		ID: uuid.New(), CommandID: id, EventType: "acked",
		Actor: domain.CommandActorSensor, Details: json.RawMessage(`{}`), CreatedAt: s.now(),
	}
	cmd, err := s.store.AckSensorCommand(ctx, id, sensorID, s.now(), audit)
	return mapStoreErr(cmd, err)
}

// MarkRunning records that sensor started execution.
func (s *Service) MarkRunning(ctx context.Context, id uuid.UUID, sensorID string) (domain.SensorCommand, error) {
	audit := domain.SensorCommandAudit{
		ID: uuid.New(), CommandID: id, EventType: "running",
		Actor: domain.CommandActorSensor, Details: json.RawMessage(`{}`), CreatedAt: s.now(),
	}
	cmd, err := s.store.MarkSensorCommandRunning(ctx, id, strings.TrimSpace(sensorID), s.now(), audit)
	return mapStoreErr(cmd, err)
}

// Complete records success/failure from sensor.
func (s *Service) Complete(ctx context.Context, id uuid.UUID, sensorID string, success bool, result json.RawMessage, errMsg string) (domain.SensorCommand, error) {
	if result == nil {
		result = json.RawMessage(`{}`)
	}
	if !json.Valid(result) {
		return domain.SensorCommand{}, fmt.Errorf("%w: result must be JSON", ErrValidation)
	}
	event := "succeeded"
	if !success {
		event = "failed"
	}
	audit := domain.SensorCommandAudit{
		ID: uuid.New(), CommandID: id, EventType: event,
		Actor: domain.CommandActorSensor, Details: json.RawMessage(`{}`), CreatedAt: s.now(),
	}
	cmd, err := s.store.CompleteSensorCommand(ctx, id, strings.TrimSpace(sensorID), success, result, errMsg, s.now(), audit)
	return mapStoreErr(cmd, err)
}

// Cancel cancels a pending/acked command (operator).
func (s *Service) Cancel(ctx context.Context, id uuid.UUID) (domain.SensorCommand, error) {
	audit := domain.SensorCommandAudit{
		ID: uuid.New(), CommandID: id, EventType: "cancelled",
		Actor: domain.CommandActorOperator, Details: json.RawMessage(`{}`), CreatedAt: s.now(),
	}
	cmd, err := s.store.CancelSensorCommand(ctx, id, s.now(), audit)
	return mapStoreErr(cmd, err)
}

func mapStoreErr(cmd domain.SensorCommand, err error) (domain.SensorCommand, error) {
	if err == nil {
		return cmd, nil
	}
	if errors.Is(err, postgres.ErrCommandNotFound) || isNoRows(err) {
		return domain.SensorCommand{}, ErrNotFound
	}
	if errors.Is(err, postgres.ErrCommandConflict) {
		return cmd, fmt.Errorf("%w: %v", ErrConflict, err)
	}
	return domain.SensorCommand{}, err
}
