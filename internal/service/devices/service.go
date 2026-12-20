package devices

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
	"github.com/Network-Detection-and-Response/backend/internal/secrets"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrValidation = errors.New("validation error")
	ErrNotFound   = errors.New("not found")
	ErrForbidden  = errors.New("forbidden")
	ErrConflict   = errors.New("conflict")
)

var sensorIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$`)

// Store is the persistence surface for device management.
type Store interface {
	WithinTx(ctx context.Context, fn func(tx pgx.Tx) error) error
	CreateDeviceTx(ctx context.Context, tx pgx.Tx, d domain.Device) (domain.Device, error)
	CreateEnrollmentTokenTx(ctx context.Context, tx pgx.Tx, t domain.DeviceEnrollmentToken) (domain.DeviceEnrollmentToken, error)
	ListDevicesByOrganization(ctx context.Context, orgID uuid.UUID) ([]domain.Device, error)
	GetDeviceByOrgAndID(ctx context.Context, orgID, deviceID uuid.UUID) (domain.Device, error)
	GetDeviceByOrgAndSensorID(ctx context.Context, orgID uuid.UUID, sensorID string) (domain.Device, error)
	HasActiveAPIKey(ctx context.Context, deviceID uuid.UUID) (bool, error)
	GetActiveAPIKeyMeta(ctx context.Context, deviceID uuid.UUID) (domain.DeviceAPIKey, error)
	RevokeDeviceFully(ctx context.Context, deviceID uuid.UUID, now time.Time) error
	RevokePendingEnrollmentTokensTx(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, now time.Time) error
	RotateDeviceAPIKey(ctx context.Context, deviceID, orgID uuid.UUID, actor *uuid.UUID, now time.Time) (string, domain.DeviceAPIKey, error)
	ExchangeEnrollmentToken(ctx context.Context, rawToken string, expectedSensorID string, now time.Time) (postgres.ExchangeEnrollmentTokenResult, error)
	InsertSecurityAudit(ctx context.Context, e domain.SecurityAuditEntry) error
	InsertSecurityAuditTx(ctx context.Context, tx pgx.Tx, e domain.SecurityAuditEntry) error
}

// Service manages devices, enrollment, and API keys.
type Service struct {
	Store          Store
	EnrollmentTTL  time.Duration
	OfflineAfter   time.Duration
	Now            func() time.Time
}

func NewService(store Store, enrollmentTTL time.Duration) *Service {
	if enrollmentTTL <= 0 {
		enrollmentTTL = 10 * time.Minute
	}
	return &Service{
		Store:         store,
		EnrollmentTTL: enrollmentTTL,
		OfflineAfter:  5 * time.Minute,
		Now:           func() time.Time { return time.Now().UTC() },
	}
}

// DeviceView is the API-facing device card (no secrets).
type DeviceView struct {
	ID              string  `json:"id"`
	OrganizationID  string  `json:"organization_id"`
	Name            string  `json:"name"`
	SensorID        string  `json:"sensor_id"`
	Status          string  `json:"status"`
	CreatedAt       string  `json:"created_at"`
	UpdatedAt       string  `json:"updated_at"`
	LastSeenAt      *string `json:"last_seen_at"`
	LastFlowAt      *string `json:"last_flow_at"`
	RevokedAt       *string `json:"revoked_at"`
	FlowCount       int64   `json:"flow_count"`
	HasActiveAPIKey bool    `json:"has_active_api_key"`
	APIKeyCreatedAt *string `json:"api_key_created_at,omitempty"`
	APIKeyLastUsed  *string `json:"api_key_last_used_at,omitempty"`
}

// CreateResult returns the device and one-time enrollment token.
type CreateResult struct {
	Device          DeviceView `json:"device"`
	EnrollmentToken string     `json:"enrollment_token"`
	ExpiresAt       string     `json:"enrollment_expires_at"`
	TokenID         string     `json:"enrollment_token_id"`
}

// CreateDeviceInput is the create-device request.
type CreateDeviceInput struct {
	Name     string
	SensorID string
}

// Create creates a device and a one-time enrollment token.
func (s *Service) Create(ctx context.Context, orgID, actorID uuid.UUID, in CreateDeviceInput) (CreateResult, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 120 {
		return CreateResult{}, fmt.Errorf("%w: name is required (1..120)", ErrValidation)
	}
	sensorID := strings.TrimSpace(in.SensorID)
	if sensorID == "" {
		sensorID = "sensor_" + uuidWithoutDashes(uuid.New())[:12]
	}
	if !sensorIDPattern.MatchString(sensorID) {
		return CreateResult{}, fmt.Errorf("%w: sensor_id must be 2..64 alphanumeric/_/-", ErrValidation)
	}

	if _, err := s.Store.GetDeviceByOrgAndSensorID(ctx, orgID, sensorID); err == nil {
		return CreateResult{}, fmt.Errorf("%w: sensor_id already exists in organization", ErrConflict)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return CreateResult{}, err
	}

	now := s.Now()
	var (
		device domain.Device
		tok   domain.DeviceEnrollmentToken
		plain string
	)
	err := s.Store.WithinTx(ctx, func(tx pgx.Tx) error {
		actor := actorID
		d := domain.Device{
			ID:              uuid.New(),
			OrganizationID:  orgID,
			CreatedByUserID: &actor,
			Name:            name,
			SensorID:        sensorID,
			Status:          domain.DevicePendingEnrollment,
			CreatedAt:       now,
			UpdatedAt:       now,
			Metadata:        json.RawMessage(`{}`),
		}
		created, err := s.Store.CreateDeviceTx(ctx, tx, d)
		if err != nil {
			return err
		}
		device = created

		plainTok, hash, err := secrets.NewEnrollmentToken()
		if err != nil {
			return err
		}
		plain = plainTok
		tok = domain.DeviceEnrollmentToken{
			ID:              uuid.New(),
			DeviceID:        device.ID,
			OrganizationID:  orgID,
			TokenHash:       hash,
			Status:          domain.EnrollmentPending,
			ExpiresAt:       now.Add(s.EnrollmentTTL),
			CreatedAt:       now,
			CreatedByUserID: &actor,
		}
		tok, err = s.Store.CreateEnrollmentTokenTx(ctx, tx, tok)
		if err != nil {
			return err
		}
		org := orgID
		dev := device.ID
		return s.Store.InsertSecurityAuditTx(ctx, tx, domain.SecurityAuditEntry{
			ID:             uuid.New(),
			ActorUserID:    &actor,
			OrganizationID: &org,
			DeviceID:       &dev,
			Action:         domain.AuditDeviceCreated,
			Metadata:       json.RawMessage(`{"enrollment":true}`),
			CreatedAt:      now,
		})
	})
	if err != nil {
		return CreateResult{}, err
	}

	view, err := s.toView(ctx, device)
	if err != nil {
		return CreateResult{}, err
	}
	return CreateResult{
		Device:          view,
		EnrollmentToken: plain,
		ExpiresAt:       tok.ExpiresAt.UTC().Format(time.RFC3339),
		TokenID:         tok.ID.String(),
	}, nil
}

// List returns devices for the organization.
func (s *Service) List(ctx context.Context, orgID uuid.UUID) ([]DeviceView, error) {
	devices, err := s.Store.ListDevicesByOrganization(ctx, orgID)
	if err != nil {
		return nil, err
	}
	out := make([]DeviceView, 0, len(devices))
	for _, d := range devices {
		v, err := s.toView(ctx, d)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// Get returns one device in the organization.
func (s *Service) Get(ctx context.Context, orgID, deviceID uuid.UUID) (DeviceView, error) {
	d, err := s.Store.GetDeviceByOrgAndID(ctx, orgID, deviceID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DeviceView{}, ErrNotFound
		}
		return DeviceView{}, err
	}
	return s.toView(ctx, d)
}

// CreateEnrollmentToken issues a new enrollment token and revokes pending ones.
func (s *Service) CreateEnrollmentToken(ctx context.Context, orgID, deviceID, actorID uuid.UUID) (token string, expiresAt time.Time, tokenID uuid.UUID, err error) {
	d, err := s.Store.GetDeviceByOrgAndID(ctx, orgID, deviceID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", time.Time{}, uuid.Nil, ErrNotFound
		}
		return "", time.Time{}, uuid.Nil, err
	}
	if d.Status == domain.DeviceRevoked {
		return "", time.Time{}, uuid.Nil, fmt.Errorf("%w: device revoked", ErrValidation)
	}
	now := s.Now()
	var plain string
	var tok domain.DeviceEnrollmentToken
	err = s.Store.WithinTx(ctx, func(tx pgx.Tx) error {
		if err := s.Store.RevokePendingEnrollmentTokensTx(ctx, tx, deviceID, now); err != nil {
			return err
		}
		p, hash, err := secrets.NewEnrollmentToken()
		if err != nil {
			return err
		}
		plain = p
		actor := actorID
		tok = domain.DeviceEnrollmentToken{
			ID:              uuid.New(),
			DeviceID:        deviceID,
			OrganizationID:  orgID,
			TokenHash:       hash,
			Status:          domain.EnrollmentPending,
			ExpiresAt:       now.Add(s.EnrollmentTTL),
			CreatedAt:       now,
			CreatedByUserID: &actor,
		}
		tok, err = s.Store.CreateEnrollmentTokenTx(ctx, tx, tok)
		if err != nil {
			return err
		}
		org := orgID
		dev := deviceID
		return s.Store.InsertSecurityAuditTx(ctx, tx, domain.SecurityAuditEntry{
			ID: uuid.New(), ActorUserID: &actor, OrganizationID: &org, DeviceID: &dev,
			Action: domain.AuditEnrollmentCreated, Metadata: json.RawMessage(`{}`), CreatedAt: now,
		})
	})
	return plain, tok.ExpiresAt, tok.ID, err
}

// RevokePendingEnrollment revokes unused enrollment tokens for a device.
func (s *Service) RevokePendingEnrollment(ctx context.Context, orgID, deviceID, actorID uuid.UUID) error {
	if _, err := s.Store.GetDeviceByOrgAndID(ctx, orgID, deviceID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	now := s.Now()
	return s.Store.WithinTx(ctx, func(tx pgx.Tx) error {
		if err := s.Store.RevokePendingEnrollmentTokensTx(ctx, tx, deviceID, now); err != nil {
			return err
		}
		actor := actorID
		org := orgID
		dev := deviceID
		return s.Store.InsertSecurityAuditTx(ctx, tx, domain.SecurityAuditEntry{
			ID: uuid.New(), ActorUserID: &actor, OrganizationID: &org, DeviceID: &dev,
			Action: domain.AuditEnrollmentRevoked, Metadata: json.RawMessage(`{}`), CreatedAt: now,
		})
	})
}

// RevokeDevice revokes device and all keys.
func (s *Service) RevokeDevice(ctx context.Context, orgID, deviceID, actorID uuid.UUID) error {
	if _, err := s.Store.GetDeviceByOrgAndID(ctx, orgID, deviceID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	now := s.Now()
	if err := s.Store.RevokeDeviceFully(ctx, deviceID, now); err != nil {
		return err
	}
	actor := actorID
	org := orgID
	dev := deviceID
	_ = s.Store.InsertSecurityAudit(ctx, domain.SecurityAuditEntry{
		ID: uuid.New(), ActorUserID: &actor, OrganizationID: &org, DeviceID: &dev,
		Action: domain.AuditDeviceRevoked, Metadata: json.RawMessage(`{}`), CreatedAt: now,
	})
	return nil
}

// RotateAPIKey issues a new API key (plaintext once) and revokes the previous active key.
func (s *Service) RotateAPIKey(ctx context.Context, orgID, deviceID, actorID uuid.UUID) (plaintext string, err error) {
	actor := actorID
	plain, _, err := s.Store.RotateDeviceAPIKey(ctx, deviceID, orgID, &actor, s.Now())
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	org := orgID
	dev := deviceID
	_ = s.Store.InsertSecurityAudit(ctx, domain.SecurityAuditEntry{
		ID: uuid.New(), ActorUserID: &actor, OrganizationID: &org, DeviceID: &dev,
		Action: domain.AuditAPIKeyRotated, Metadata: json.RawMessage(`{}`), CreatedAt: s.Now(),
	})
	return plain, nil
}

// Enroll exchanges a one-time enrollment token for a device API key.
func (s *Service) Enroll(ctx context.Context, rawToken, sensorID string) (deviceID, sensor string, apiKey string, err error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" || !strings.HasPrefix(rawToken, secrets.EnrollmentTokenPrefix) {
		return uuid.Nil.String(), "", "", ErrNotFound
	}
	res, err := s.Store.ExchangeEnrollmentToken(ctx, rawToken, strings.TrimSpace(sensorID), s.Now())
	if err != nil {
		if errors.Is(err, postgres.ErrEnrollmentInvalid) || errors.Is(err, postgres.ErrEnrollmentSensorMismatch) {
			return "", "", "", ErrNotFound
		}
		return "", "", "", err
	}
	org := res.OrganizationID
	dev := res.Device.ID
	_ = s.Store.InsertSecurityAudit(ctx, domain.SecurityAuditEntry{
		ID: uuid.New(), OrganizationID: &org, DeviceID: &dev,
		Action: domain.AuditEnrollmentUsed, Metadata: json.RawMessage(`{}`), CreatedAt: s.Now(),
	})
	return res.Device.ID.String(), res.Device.SensorID, res.PlaintextKey, nil
}

func (s *Service) toView(ctx context.Context, d domain.Device) (DeviceView, error) {
	status := d.Status
	if status == domain.DeviceActive || status == domain.DeviceOffline {
		status = s.deriveOnlineStatus(d)
	}
	hasKey, err := s.Store.HasActiveAPIKey(ctx, d.ID)
	if err != nil {
		return DeviceView{}, err
	}
	v := DeviceView{
		ID:              d.ID.String(),
		OrganizationID:  d.OrganizationID.String(),
		Name:            d.Name,
		SensorID:        d.SensorID,
		Status:          status,
		CreatedAt:       d.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:       d.UpdatedAt.UTC().Format(time.RFC3339),
		LastSeenAt:      formatTimePtr(d.LastSeenAt),
		LastFlowAt:      formatTimePtr(d.LastFlowAt),
		RevokedAt:       formatTimePtr(d.RevokedAt),
		FlowCount:       d.FlowCount,
		HasActiveAPIKey: hasKey,
	}
	if hasKey {
		meta, err := s.Store.GetActiveAPIKeyMeta(ctx, d.ID)
		if err == nil {
			created := meta.CreatedAt.UTC().Format(time.RFC3339)
			v.APIKeyCreatedAt = &created
			v.APIKeyLastUsed = formatTimePtr(meta.LastUsedAt)
		}
	}
	return v, nil
}

func (s *Service) deriveOnlineStatus(d domain.Device) string {
	if d.Status == domain.DeviceRevoked {
		return domain.DeviceRevoked
	}
	ref := d.LastSeenAt
	if ref == nil {
		ref = d.LastFlowAt
	}
	if ref == nil {
		if d.Status == domain.DevicePendingEnrollment {
			return domain.DevicePendingEnrollment
		}
		return domain.DeviceOffline
	}
	if s.Now().Sub(ref.UTC()) > s.OfflineAfter {
		return domain.DeviceOffline
	}
	return domain.DeviceActive
}

func formatTimePtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

func uuidWithoutDashes(id uuid.UUID) string {
	return fmt.Sprintf("%x", id[:])
}
