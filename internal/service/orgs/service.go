package orgs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrValidation = errors.New("validation error")
	ErrNotFound   = errors.New("not found")
	ErrForbidden  = errors.New("forbidden")
	ErrConflict   = errors.New("conflict")
)

// Store persists organizations and memberships.
type Store interface {
	GetOrganizationByID(ctx context.Context, id uuid.UUID) (domain.Organization, error)
	GetActiveMembership(ctx context.Context, orgID, userID uuid.UUID) (domain.OrganizationMembership, error)
	ListOrganizationMembers(ctx context.Context, orgID uuid.UUID) ([]domain.OrganizationMembership, []domain.User, error)
	GetUserByNormalizedLogin(ctx context.Context, loginNormalized string) (domain.User, error)
	CreateMembership(ctx context.Context, m domain.OrganizationMembership) (domain.OrganizationMembership, error)
	UpdateMembershipRole(ctx context.Context, orgID, userID uuid.UUID, role string, now time.Time) error
	RevokeMembership(ctx context.Context, orgID, userID uuid.UUID, now time.Time) error
	InsertSecurityAudit(ctx context.Context, e domain.SecurityAuditEntry) error
}

// Service manages organization profile and memberships.
type Service struct {
	Store Store
	Now   func() time.Time
}

func NewService(store Store) *Service {
	return &Service{Store: store, Now: func() time.Time { return time.Now().UTC() }}
}

// CurrentView is the active organization snapshot for the UI.
type CurrentView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Slug      string `json:"slug"`
	Status    string `json:"status"`
	Role      string `json:"role"`
	CreatedAt string `json:"created_at"`
}

// MemberView is one organization member.
type MemberView struct {
	UserID    string `json:"user_id"`
	Name      string `json:"name"`
	Nickname  string `json:"nickname"`
	Login     string `json:"login"`
	Role      string `json:"role"`
	CreatedAt string `json:"created_at"`
}

// GetCurrent returns org + caller's role.
func (s *Service) GetCurrent(ctx context.Context, orgID, userID uuid.UUID) (CurrentView, error) {
	org, err := s.Store.GetOrganizationByID(ctx, orgID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CurrentView{}, ErrNotFound
		}
		return CurrentView{}, err
	}
	if org.IsSystem {
		return CurrentView{}, ErrNotFound
	}
	m, err := s.Store.GetActiveMembership(ctx, orgID, userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CurrentView{}, ErrNotFound
		}
		return CurrentView{}, err
	}
	return CurrentView{
		ID: org.ID.String(), Name: org.Name, Slug: org.Slug, Status: org.Status,
		Role: m.Role, CreatedAt: org.CreatedAt.UTC().Format(time.RFC3339),
	}, nil
}

// ListMembers returns active members.
func (s *Service) ListMembers(ctx context.Context, orgID uuid.UUID) ([]MemberView, error) {
	memberships, users, err := s.Store.ListOrganizationMembers(ctx, orgID)
	if err != nil {
		return nil, err
	}
	out := make([]MemberView, 0, len(memberships))
	for i := range memberships {
		out = append(out, MemberView{
			UserID:    users[i].ID.String(),
			Name:      users[i].Name,
			Nickname:  users[i].Nickname,
			Login:     users[i].Login,
			Role:      memberships[i].Role,
			CreatedAt: memberships[i].CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	return out, nil
}

// AddMember adds an existing user by login.
func (s *Service) AddMember(ctx context.Context, orgID, actorID uuid.UUID, login, role string) (MemberView, error) {
	role = strings.ToUpper(strings.TrimSpace(role))
	if role != domain.RoleAdmin && role != domain.RoleAnalyst && role != domain.RoleViewer {
		return MemberView{}, fmt.Errorf("%w: role must be ADMIN, ANALYST or VIEWER", ErrValidation)
	}
	login = strings.ToLower(strings.TrimSpace(login))
	if login == "" {
		return MemberView{}, fmt.Errorf("%w: login is required", ErrValidation)
	}
	user, err := s.Store.GetUserByNormalizedLogin(ctx, login)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return MemberView{}, ErrNotFound
		}
		return MemberView{}, err
	}
	if _, err := s.Store.GetActiveMembership(ctx, orgID, user.ID); err == nil {
		return MemberView{}, fmt.Errorf("%w: already a member", ErrConflict)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return MemberView{}, err
	}
	now := s.Now()
	m, err := s.Store.CreateMembership(ctx, domain.OrganizationMembership{
		ID: uuid.New(), OrganizationID: orgID, UserID: user.ID,
		Role: role, Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		return MemberView{}, err
	}
	actor := actorID
	org := orgID
	_ = s.Store.InsertSecurityAudit(ctx, domain.SecurityAuditEntry{
		ID: uuid.New(), ActorUserID: &actor, OrganizationID: &org,
		Action: domain.AuditMemberAdded, Metadata: json.RawMessage(`{"role":"` + role + `"}`), CreatedAt: now,
	})
	return MemberView{
		UserID: user.ID.String(), Name: user.Name, Nickname: user.Nickname, Login: user.Login,
		Role: m.Role, CreatedAt: m.CreatedAt.UTC().Format(time.RFC3339),
	}, nil
}

// UpdateMemberRole changes a member's role (cannot demote last OWNER via this path for self-OWNER removal).
func (s *Service) UpdateMemberRole(ctx context.Context, orgID, actorID, targetUserID uuid.UUID, role string) error {
	role = strings.ToUpper(strings.TrimSpace(role))
	if role != domain.RoleAdmin && role != domain.RoleAnalyst && role != domain.RoleViewer && role != domain.RoleOwner {
		return fmt.Errorf("%w: invalid role", ErrValidation)
	}
	target, err := s.Store.GetActiveMembership(ctx, orgID, targetUserID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if target.Role == domain.RoleOwner && role != domain.RoleOwner {
		// Prevent removing the last OWNER.
		members, _, err := s.Store.ListOrganizationMembers(ctx, orgID)
		if err != nil {
			return err
		}
		owners := 0
		for _, m := range members {
			if m.Role == domain.RoleOwner {
				owners++
			}
		}
		if owners <= 1 {
			return fmt.Errorf("%w: cannot demote the last OWNER", ErrValidation)
		}
	}
	now := s.Now()
	if err := s.Store.UpdateMembershipRole(ctx, orgID, targetUserID, role, now); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	actor := actorID
	org := orgID
	_ = s.Store.InsertSecurityAudit(ctx, domain.SecurityAuditEntry{
		ID: uuid.New(), ActorUserID: &actor, OrganizationID: &org,
		Action: domain.AuditMemberRoleChanged, Metadata: json.RawMessage(`{}`), CreatedAt: now,
	})
	return nil
}

// RemoveMember revokes membership.
func (s *Service) RemoveMember(ctx context.Context, orgID, actorID, targetUserID uuid.UUID) error {
	target, err := s.Store.GetActiveMembership(ctx, orgID, targetUserID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if target.Role == domain.RoleOwner {
		members, _, err := s.Store.ListOrganizationMembers(ctx, orgID)
		if err != nil {
			return err
		}
		owners := 0
		for _, m := range members {
			if m.Role == domain.RoleOwner {
				owners++
			}
		}
		if owners <= 1 {
			return fmt.Errorf("%w: cannot remove the last OWNER", ErrValidation)
		}
	}
	now := s.Now()
	if err := s.Store.RevokeMembership(ctx, orgID, targetUserID, now); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	actor := actorID
	org := orgID
	_ = s.Store.InsertSecurityAudit(ctx, domain.SecurityAuditEntry{
		ID: uuid.New(), ActorUserID: &actor, OrganizationID: &org,
		Action: domain.AuditMemberRevoked, Metadata: json.RawMessage(`{}`), CreatedAt: now,
	})
	return nil
}
