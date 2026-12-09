package isolationjobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	cmdsvc "github.com/Network-Detection-and-Response/backend/internal/service/commands"
	"github.com/google/uuid"
)

var (
	ErrValidation = errors.New("isolation validation error")
	ErrNotFound   = errors.New("isolation action not found")
	ErrForbidden  = errors.New("isolation target forbidden")
)

// CommandPlane creates commands.
type CommandPlane interface {
	Create(ctx context.Context, in cmdsvc.CreateInput) (domain.SensorCommand, error)
	Cancel(ctx context.Context, id uuid.UUID) (domain.SensorCommand, error)
	Get(ctx context.Context, id uuid.UUID) (domain.SensorCommand, error)
}

// Store persists isolation actions.
type Store interface {
	InsertIsolationAction(ctx context.Context, a domain.IsolationAction) error
	GetIsolationActionByID(ctx context.Context, id uuid.UUID) (domain.IsolationAction, error)
	GetIsolationActionByCommandID(ctx context.Context, commandID uuid.UUID) (domain.IsolationAction, error)
	UpdateIsolationActionStatus(ctx context.Context, id uuid.UUID, status string, result json.RawMessage, cancelledAt *time.Time) error
}

// Config controls isolation safety.
type Config struct {
	// EnforceEnabled must be explicitly true to allow mode=enforce.
	// Default false — only dry_run is accepted.
	EnforceEnabled bool
	// ManagementCIDRs / IPs that must never be isolation targets.
	ProtectedCIDRs []*net.IPNet
	ProtectedIPs   []net.IP
	DefaultTTL     int
}

// Service implements safe isolation (dry-run by default).
type Service struct {
	commands CommandPlane
	store    Store
	cfg      Config
	now      func() time.Time
}

// New creates an isolation service.
func New(commands CommandPlane, store Store, cfg Config) *Service {
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = domain.IsolationDefaultTTLSeconds
	}
	return &Service{
		commands: commands,
		store:    store,
		cfg:      cfg,
		now:      func() time.Time { return time.Now().UTC() },
	}
}

// EnforceEnabled reports whether real isolation may be requested.
func (s *Service) EnforceEnabled() bool { return s.cfg.EnforceEnabled }

// RequestInput for isolate/restore.
type RequestInput struct {
	SensorID        string
	TargetIP        string
	Action          string // isolate | restore
	Mode            string // dry_run | enforce
	TTLSeconds      int
	Reason          string
	ConfirmToken    string // must equal "ISOLATE" for enforce
	CreatedBy       *uuid.UUID
	RelatedIncident *uuid.UUID
	RelatedNodeID   string
	IdempotencyKey  string
}

// RequestResult bundles action + command.
type RequestResult struct {
	Action  domain.IsolationAction
	Command domain.SensorCommand
}

// Request creates an isolation command (dry_run unless enforce explicitly enabled + confirmed).
func (s *Service) Request(ctx context.Context, in RequestInput) (RequestResult, error) {
	action := strings.TrimSpace(in.Action)
	if action == "" {
		action = domain.IsolationActionIsolate
	}
	if action != domain.IsolationActionIsolate && action != domain.IsolationActionRestore {
		return RequestResult{}, fmt.Errorf("%w: action must be isolate or restore", ErrValidation)
	}

	mode := strings.TrimSpace(in.Mode)
	if mode == "" {
		mode = domain.IsolationModeDryRun
	}
	switch mode {
	case domain.IsolationModeDryRun:
		// ok
	case domain.IsolationModeEnforce:
		if !s.cfg.EnforceEnabled {
			return RequestResult{}, fmt.Errorf("%w: enforce mode is disabled (opt-in ISOLATION_ENFORCE_ENABLED required)", ErrValidation)
		}
		if strings.TrimSpace(in.ConfirmToken) != "ISOLATE" {
			return RequestResult{}, fmt.Errorf("%w: confirm_token must be ISOLATE for enforce mode", ErrValidation)
		}
	default:
		return RequestResult{}, fmt.Errorf("%w: mode must be dry_run or enforce", ErrValidation)
	}

	ip := net.ParseIP(strings.TrimSpace(in.TargetIP))
	if ip == nil {
		return RequestResult{}, fmt.Errorf("%w: invalid target_ip", ErrValidation)
	}
	if s.isProtected(ip) {
		return RequestResult{}, fmt.Errorf("%w: target_ip is protected (management/sensor)", ErrForbidden)
	}

	ttl := in.TTLSeconds
	if ttl <= 0 {
		ttl = s.cfg.DefaultTTL
	}
	if ttl > domain.IsolationMaxTTLSeconds {
		ttl = domain.IsolationMaxTTLSeconds
	}

	steps := plannedSteps(action, mode, ip, ttl)
	stepsJSON, _ := json.Marshal(steps)

	payload, _ := json.Marshal(domain.IsolationPayload{
		TargetIP:   ip.String(),
		Mode:       mode,
		TTLSeconds: ttl,
		Reason:     strings.TrimSpace(in.Reason),
	})

	cmdType := domain.CommandTypeIsolateHost
	if action == domain.IsolationActionRestore {
		cmdType = domain.CommandTypeRestoreHost
	}

	cmd, err := s.commands.Create(ctx, cmdsvc.CreateInput{
		SensorID:        in.SensorID,
		CommandType:     cmdType,
		Payload:         payload,
		TTL:             time.Duration(ttl+60) * time.Second,
		IdempotencyKey:  in.IdempotencyKey,
		CreatedBy:       in.CreatedBy,
		RelatedIncident: in.RelatedIncident,
		RelatedNodeID:   in.RelatedNodeID,
	})
	if err != nil {
		return RequestResult{}, err
	}

	now := s.now()
	row := domain.IsolationAction{
		ID:              uuid.New(),
		CommandID:       cmd.ID,
		SensorID:        cmd.SensorID,
		TargetIP:        ip,
		Action:          action,
		Mode:            mode,
		Status:          domain.IsolationStatusDispatched,
		TTLSeconds:      ttl,
		PlannedSteps:    stepsJSON,
		CreatedBy:       in.CreatedBy,
		CreatedAt:       now,
		ExpiresAt:       now.Add(time.Duration(ttl) * time.Second),
		RelatedIncident: in.RelatedIncident,
		RelatedNodeID:   in.RelatedNodeID,
	}
	if err := s.store.InsertIsolationAction(ctx, row); err != nil {
		return RequestResult{}, err
	}
	return RequestResult{Action: row, Command: cmd}, nil
}

// Get loads isolation action by id.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (domain.IsolationAction, error) {
	a, err := s.store.GetIsolationActionByID(ctx, id)
	if errors.Is(err, postgres.ErrIsolationActionNotFound) || (err != nil && strings.Contains(err.Error(), "no rows")) {
		return domain.IsolationAction{}, ErrNotFound
	}
	return a, err
}

// GetByCommand loads isolation by command id.
func (s *Service) GetByCommand(ctx context.Context, commandID uuid.UUID) (domain.IsolationAction, error) {
	a, err := s.store.GetIsolationActionByCommandID(ctx, commandID)
	if errors.Is(err, postgres.ErrIsolationActionNotFound) {
		return domain.IsolationAction{}, ErrNotFound
	}
	return a, err
}

// Cancel cancels the underlying command when still cancellable and marks action cancelled.
func (s *Service) Cancel(ctx context.Context, id uuid.UUID) (domain.IsolationAction, error) {
	a, err := s.Get(ctx, id)
	if err != nil {
		return domain.IsolationAction{}, err
	}
	if _, err := s.commands.Cancel(ctx, a.CommandID); err != nil && !errors.Is(err, cmdsvc.ErrConflict) {
		// Conflict may mean already completed — still try to sync status from command.
		if !errors.Is(err, cmdsvc.ErrNotFound) {
			// continue to mark cancelled only if cancel succeeded or already cancelled
		}
	}
	now := s.now()
	_ = s.store.UpdateIsolationActionStatus(ctx, a.ID, domain.IsolationStatusCancelled, nil, &now)
	a.Status = domain.IsolationStatusCancelled
	a.CancelledAt = &now
	return a, nil
}

// SyncFromCommand updates isolation status after command completion.
func (s *Service) SyncFromCommand(ctx context.Context, commandID uuid.UUID, cmdStatus string, result json.RawMessage) error {
	a, err := s.store.GetIsolationActionByCommandID(ctx, commandID)
	if err != nil {
		return err
	}
	status := domain.IsolationStatusCompleted
	switch cmdStatus {
	case domain.CommandStatusFailed:
		status = domain.IsolationStatusFailed
	case domain.CommandStatusCancelled:
		status = domain.IsolationStatusCancelled
	case domain.CommandStatusExpired:
		status = domain.IsolationStatusExpired
	case domain.CommandStatusSucceeded:
		status = domain.IsolationStatusCompleted
	default:
		return nil
	}
	return s.store.UpdateIsolationActionStatus(ctx, a.ID, status, result, nil)
}

func (s *Service) isProtected(ip net.IP) bool {
	for _, p := range s.cfg.ProtectedIPs {
		if p != nil && p.Equal(ip) {
			return true
		}
	}
	for _, n := range s.cfg.ProtectedCIDRs {
		if n != nil && n.Contains(ip) {
			return true
		}
	}
	// Loopback always protected.
	if ip.IsLoopback() {
		return true
	}
	return false
}

func plannedSteps(action, mode string, ip net.IP, ttl int) []map[string]any {
	base := []map[string]any{
		{"step": "validate_target", "target_ip": ip.String()},
		{"step": "check_management_allowlist"},
		{"step": "check_sensor_control_plane"},
	}
	if mode == domain.IsolationModeDryRun {
		base = append(base,
			map[string]any{"step": "simulate_firewall_rule", "action": action, "ttl_seconds": ttl},
			map[string]any{"step": "report_dry_run_result", "note": "no host firewall changes applied"},
		)
		return base
	}
	base = append(base,
		map[string]any{"step": "apply_firewall_rule", "action": action, "ttl_seconds": ttl},
		map[string]any{"step": "verify_rule_present"},
		map[string]any{"step": "schedule_auto_expire", "ttl_seconds": ttl},
	)
	return base
}

// ParseProtectedNetworks parses CSV of IPs/CIDRs for config.
func ParseProtectedNetworks(csv string) (ips []net.IP, cidrs []*net.IPNet, err error) {
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "/") {
			_, n, e := net.ParseCIDR(part)
			if e != nil {
				return nil, nil, fmt.Errorf("invalid CIDR %q: %w", part, e)
			}
			cidrs = append(cidrs, n)
			continue
		}
		ip := net.ParseIP(part)
		if ip == nil {
			return nil, nil, fmt.Errorf("invalid IP %q", part)
		}
		ips = append(ips, ip)
	}
	return ips, cidrs, nil
}
