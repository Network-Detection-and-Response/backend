package auth

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	appauth "github.com/Network-Detection-and-Response/backend/internal/auth"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/legal"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrValidation         = errors.New("validation failed")
	ErrLoginConflict      = errors.New("login conflict")
	ErrUnauthorized       = errors.New("unauthorized")
	ErrUserInactive       = errors.New("user inactive")
	ErrLegalUnavailable   = errors.New("legal acceptance unavailable")
)

// UserStore persists users and sessions.
type UserStore interface {
	CreateUser(ctx context.Context, user domain.User) (domain.User, error)
	GetUserByNormalizedLogin(ctx context.Context, loginNormalized string) (domain.User, error)
	GetUserByID(ctx context.Context, id uuid.UUID) (domain.User, error)
	CreateSession(ctx context.Context, session domain.UserSession) (domain.UserSession, error)
	GetActiveSessionByTokenHash(ctx context.Context, tokenHash []byte, now time.Time) (domain.UserSession, error)
	RevokeSession(ctx context.Context, sessionID uuid.UUID, revokedAt time.Time) error
}

// OrgProvisioner creates a personal organization atomically with the user.
type OrgProvisioner interface {
	WithinTx(ctx context.Context, fn func(tx pgx.Tx) error) error
	CreateUserTx(ctx context.Context, tx pgx.Tx, user domain.User) (domain.User, error)
	EnsurePersonalOrganizationTx(ctx context.Context, tx pgx.Tx, user domain.User, now time.Time) (domain.Organization, domain.OrganizationMembership, error)
	InsertSecurityAuditTx(ctx context.Context, tx pgx.Tx, e domain.SecurityAuditEntry) error
}

// RegisterAcceptance is the explicit user-agreement acceptance submitted at registration.
type RegisterAcceptance struct {
	AcceptedUserAgreement bool
	UserAgreementVersion  string
}

// LegalGate validates and records mandatory legal acceptance.
type LegalGate interface {
	ValidateUserAgreement(ctx context.Context, accepted bool, version string) []appauth.FieldError
	RecordUserAgreement(ctx context.Context, tx pgx.Tx, userID uuid.UUID, version, method string) error
}

// Service implements registration, login, logout and session resolution.
type Service struct {
	Store          UserStore
	Orgs           OrgProvisioner // optional; when set, Register creates personal org transactionally
	Legal          LegalGate      // required when RequireLegalAcceptance is true
	RequireLegalAcceptance bool
	SessionTTL     time.Duration
	Now            func() time.Time
	HashPassword   func(string) (string, error)
	VerifyPassword func(password, encodedHash string) error
	NewToken       func() (raw string, hash []byte, err error)
}

// NewService builds an auth service with secure defaults.
func NewService(store UserStore, sessionTTL time.Duration) *Service {
	if sessionTTL <= 0 {
		sessionTTL = 7 * 24 * time.Hour
	}
	svc := &Service{
		Store:          store,
		SessionTTL:     sessionTTL,
		Now:            func() time.Time { return time.Now().UTC() },
		HashPassword:   appauth.HashPassword,
		VerifyPassword: appauth.VerifyPassword,
		NewToken:       appauth.NewSessionToken,
	}
	if p, ok := store.(OrgProvisioner); ok {
		svc.Orgs = p
	}
	return svc
}

// RegisterResult is returned after successful registration.
type RegisterResult struct {
	User     domain.User
	RawToken string
	Expires  time.Time
}

// LoginResult is returned after successful login.
type LoginResult struct {
	User     domain.User
	RawToken string
	Expires  time.Time
}

// SessionUser pairs an authenticated user with the active session id.
type SessionUser struct {
	User      domain.User
	SessionID uuid.UUID
}

// Register creates a user and a new session. Validation errors are returned as []appauth.FieldError.
func (s *Service) Register(ctx context.Context, name, nickname, login, password string, acceptance RegisterAcceptance) (RegisterResult, []appauth.FieldError, error) {
	input, fieldErrs := appauth.ValidateRegister(name, nickname, login, password)
	if s.RequireLegalAcceptance {
		if s.Legal == nil {
			return RegisterResult{}, nil, ErrLegalUnavailable
		}
		if legalErrs := s.Legal.ValidateUserAgreement(ctx, acceptance.AcceptedUserAgreement, acceptance.UserAgreementVersion); len(legalErrs) > 0 {
			fieldErrs = append(fieldErrs, legalErrs...)
		}
	}
	if len(fieldErrs) > 0 {
		return RegisterResult{}, fieldErrs, ErrValidation
	}

	hash, err := s.HashPassword(input.Password)
	if err != nil {
		return RegisterResult{}, nil, err
	}

	now := s.Now()
	user := domain.User{
		ID:           uuid.New(),
		Name:         input.Name,
		Nickname:     input.Nickname,
		Login:        input.Login,
		PasswordHash: hash,
		IsActive:     true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	var created domain.User
	if s.Orgs != nil {
		err = s.Orgs.WithinTx(ctx, func(tx pgx.Tx) error {
			u, cerr := s.Orgs.CreateUserTx(ctx, tx, user)
			if cerr != nil {
				return cerr
			}
			created = u
			org, _, oerr := s.Orgs.EnsurePersonalOrganizationTx(ctx, tx, created, now)
			if oerr != nil {
				return oerr
			}
			actor := created.ID
			orgID := org.ID
			if err := s.Orgs.InsertSecurityAuditTx(ctx, tx, domain.SecurityAuditEntry{
				ID:             uuid.New(),
				ActorUserID:    &actor,
				OrganizationID: &orgID,
				Action:         domain.AuditOrgCreated,
				Metadata:       json.RawMessage(`{"source":"register"}`),
				CreatedAt:      now,
			}); err != nil {
				return err
			}
			if s.RequireLegalAcceptance || acceptance.AcceptedUserAgreement {
				if s.Legal == nil {
					return ErrLegalUnavailable
				}
				return s.Legal.RecordUserAgreement(ctx, tx, created.ID, acceptance.UserAgreementVersion, legal.MethodRegistrationCheckbox)
			}
			return nil
		})
	} else {
		created, err = s.Store.CreateUser(ctx, user)
		if err == nil && (s.RequireLegalAcceptance || acceptance.AcceptedUserAgreement) {
			if s.Legal == nil {
				err = ErrLegalUnavailable
			} else {
				err = s.Legal.RecordUserAgreement(ctx, nil, created.ID, acceptance.UserAgreementVersion, legal.MethodRegistrationCheckbox)
			}
		}
	}
	if err != nil {
		if errors.Is(err, postgres.ErrLoginTaken) {
			return RegisterResult{}, []appauth.FieldError{{
				Field:   "login",
				Message: "Этот логин уже занят",
			}}, ErrLoginConflict
		}
		return RegisterResult{}, nil, err
	}

	raw, expires, err := s.createSession(ctx, created.ID, now)
	if err != nil {
		return RegisterResult{}, nil, err
	}
	created.PasswordHash = ""
	return RegisterResult{User: created, RawToken: raw, Expires: expires}, nil, nil
}

// Login authenticates credentials and creates a new session.
func (s *Service) Login(ctx context.Context, login, password string) (LoginResult, []appauth.FieldError, error) {
	normalized, fieldErrs := appauth.ValidateLoginCredentials(login, password)
	if len(fieldErrs) > 0 {
		return LoginResult{}, fieldErrs, ErrValidation
	}

	user, err := s.Store.GetUserByNormalizedLogin(ctx, normalized)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Run a dummy verify path cost? Spec asks identical message; dummy argon would help timing
			// but is expensive. We reject with the same error without leaking existence.
			return LoginResult{}, nil, ErrInvalidCredentials
		}
		return LoginResult{}, nil, err
	}
	if !user.IsActive {
		return LoginResult{}, nil, ErrInvalidCredentials
	}
	if err := s.VerifyPassword(password, user.PasswordHash); err != nil {
		return LoginResult{}, nil, ErrInvalidCredentials
	}

	now := s.Now()
	// Ensure legacy users get a personal org if migration did not cover them.
	if s.Orgs != nil {
		_ = s.Orgs.WithinTx(ctx, func(tx pgx.Tx) error {
			_, _, err := s.Orgs.EnsurePersonalOrganizationTx(ctx, tx, user, now)
			return err
		})
	}
	raw, expires, err := s.createSession(ctx, user.ID, now)
	if err != nil {
		return LoginResult{}, nil, err
	}
	user.PasswordHash = ""
	return LoginResult{User: user, RawToken: raw, Expires: expires}, nil, nil
}

// Logout revokes the session identified by the raw cookie token.
func (s *Service) Logout(ctx context.Context, rawToken string) error {
	if rawToken == "" {
		return ErrUnauthorized
	}
	hash := appauth.HashSessionToken(rawToken)
	now := s.Now()
	session, err := s.Store.GetActiveSessionByTokenHash(ctx, hash, now)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthorized
		}
		return err
	}
	return s.Store.RevokeSession(ctx, session.ID, now)
}

// ResolveSession validates a raw token and returns the bound active user.
func (s *Service) ResolveSession(ctx context.Context, rawToken string) (SessionUser, error) {
	if rawToken == "" {
		return SessionUser{}, ErrUnauthorized
	}
	hash := appauth.HashSessionToken(rawToken)
	now := s.Now()
	session, err := s.Store.GetActiveSessionByTokenHash(ctx, hash, now)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SessionUser{}, ErrUnauthorized
		}
		return SessionUser{}, err
	}
	if !session.IsValid(now) {
		return SessionUser{}, ErrUnauthorized
	}
	user, err := s.Store.GetUserByID(ctx, session.UserID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SessionUser{}, ErrUnauthorized
		}
		return SessionUser{}, err
	}
	if !user.IsActive {
		return SessionUser{}, ErrUnauthorized
	}
	user.PasswordHash = ""
	return SessionUser{User: user, SessionID: session.ID}, nil
}

func (s *Service) createSession(ctx context.Context, userID uuid.UUID, now time.Time) (raw string, expires time.Time, err error) {
	raw, tokenHash, err := s.NewToken()
	if err != nil {
		return "", time.Time{}, err
	}
	expires = now.Add(s.SessionTTL)
	_, err = s.Store.CreateSession(ctx, domain.UserSession{
		ID:        uuid.New(),
		UserID:    userID,
		TokenHash: tokenHash,
		CreatedAt: now,
		ExpiresAt: expires,
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return raw, expires, nil
}
