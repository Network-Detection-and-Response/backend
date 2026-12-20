package legal

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	appauth "github.com/Network-Detection-and-Response/backend/internal/auth"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/legal"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrEditionHashMismatch = errors.New("legal edition content hash mismatch")
	ErrUnknownVersion      = errors.New("unknown legal document version")
	ErrOutdatedVersion     = errors.New("outdated legal document version")
	ErrAcceptanceRequired  = errors.New("legal acceptance required")
)

// Store persists editions and acceptance history.
type Store interface {
	SyncLegalCatalog(ctx context.Context, docs []legal.Document) error
	GetCurrentLegalEdition(ctx context.Context, docType string) (domain.LegalDocumentEdition, error)
	GetLegalEdition(ctx context.Context, docType, version string) (domain.LegalDocumentEdition, error)
	InsertLegalAcceptance(ctx context.Context, acc domain.LegalAcceptance) error
	InsertLegalAcceptanceTx(ctx context.Context, tx pgx.Tx, acc domain.LegalAcceptance) error
	HasLegalAcceptance(ctx context.Context, userID, editionID uuid.UUID) (bool, error)
	HasCurrentPersonalDataConsent(ctx context.Context, userID, editionID uuid.UUID) (bool, error)
	InsertLegalConsentWithdrawal(ctx context.Context, userID uuid.UUID, method string, at time.Time) error
	ListLegalAcceptancesByUser(ctx context.Context, userID uuid.UUID) ([]domain.LegalAcceptance, error)
}

// Service implements catalog access and acceptance checks.
type Service struct {
	Store               Store
	Now                 func() time.Time
	AcceptanceRequired  bool
}

// NewService constructs a legal service.
func NewService(store Store) *Service {
	return &Service{
		Store: store,
		Now:   func() time.Time { return time.Now().UTC() },
	}
}

// Sync loads the embedded catalog into the store.
func (s *Service) Sync(ctx context.Context) error {
	docs, err := legal.Load()
	if err != nil {
		return err
	}
	return s.Store.SyncLegalCatalog(ctx, docs)
}

// CurrentDocuments returns current catalog metadata without requiring a DB round-trip for content.
func (s *Service) CurrentDocuments() ([]legal.Document, error) {
	return legal.Load()
}

// GetDocument returns a stored edition. Empty version means the current edition.
func (s *Service) GetDocument(ctx context.Context, docType, version string) (domain.LegalDocumentEdition, error) {
	var (
		edition domain.LegalDocumentEdition
		err     error
	)
	if strings.TrimSpace(version) == "" {
		edition, err = s.Store.GetCurrentLegalEdition(ctx, docType)
	} else {
		edition, err = s.Store.GetLegalEdition(ctx, docType, version)
	}
	if err != nil {
		return domain.LegalDocumentEdition{}, err
	}
	if legal.SHA256Hex([]byte(edition.Content)) != edition.ContentSHA256 {
		return domain.LegalDocumentEdition{}, fmt.Errorf("%w: %s %s", ErrEditionHashMismatch, edition.DocumentType, edition.Version)
	}
	return edition, nil
}

// ValidateUserAgreement checks registration acceptance against the current edition.
func (s *Service) ValidateUserAgreement(ctx context.Context, accepted bool, version string) []appauth.FieldError {
	current, err := s.Store.GetCurrentLegalEdition(ctx, legal.TypeUserAgreement)
	if err != nil {
		return []appauth.FieldError{{Field: "user_agreement", Message: "Не удалось проверить редакцию Пользовательского соглашения"}}
	}
	if !accepted {
		return []appauth.FieldError{{
			Field:   "user_agreement",
			Message: "Необходимо принять условия Пользовательского соглашения",
		}}
	}
	version = strings.TrimSpace(version)
	if version == "" {
		return []appauth.FieldError{{
			Field:   "user_agreement_version",
			Message: "Не указана редакция Пользовательского соглашения",
		}}
	}
	if version != current.Version {
		if _, err := s.Store.GetLegalEdition(ctx, legal.TypeUserAgreement, version); err != nil {
			return []appauth.FieldError{{
				Field:   "user_agreement_version",
				Message: "Указана неизвестная редакция Пользовательского соглашения",
			}}
		}
		return []appauth.FieldError{{
			Field:   "user_agreement_version",
			Message: "Принята устаревшая редакция Пользовательского соглашения",
		}}
	}
	return nil
}

// RecordUserAgreement stores registration acceptance of the current user agreement.
func (s *Service) RecordUserAgreement(ctx context.Context, tx pgx.Tx, userID uuid.UUID, version, method string) error {
	return s.record(ctx, tx, userID, legal.TypeUserAgreement, version, method)
}

// ValidateAndRecordConsent checks and stores personal-data consent for Telegram.
func (s *Service) ValidateAndRecordConsent(ctx context.Context, userID uuid.UUID, accepted bool, version string) error {
	current, err := s.Store.GetCurrentLegalEdition(ctx, legal.TypePersonalDataConsent)
	if err != nil {
		return err
	}
	has, err := s.Store.HasCurrentPersonalDataConsent(ctx, userID, current.ID)
	if err != nil {
		return err
	}
	if has {
		return nil
	}
	if !accepted {
		return ErrAcceptanceRequired
	}
	version = strings.TrimSpace(version)
	if version == "" || version != current.Version {
		if version != "" {
			if _, err := s.Store.GetLegalEdition(ctx, legal.TypePersonalDataConsent, version); err != nil {
				return ErrUnknownVersion
			}
			return ErrOutdatedVersion
		}
		return ErrUnknownVersion
	}
	return s.record(ctx, nil, userID, legal.TypePersonalDataConsent, version, legal.MethodTelegramLinkConsent)
}

// HasCurrentConsent reports whether the user accepted the current personal-data consent.
func (s *Service) HasCurrentConsent(ctx context.Context, userID uuid.UUID) (bool, error) {
	current, err := s.Store.GetCurrentLegalEdition(ctx, legal.TypePersonalDataConsent)
	if err != nil {
		return false, err
	}
	return s.Store.HasCurrentPersonalDataConsent(ctx, userID, current.ID)
}

// WithdrawPersonalDataConsent records Telegram consent withdrawal without deleting acceptance history.
func (s *Service) WithdrawPersonalDataConsent(ctx context.Context, userID uuid.UUID) error {
	return s.Store.InsertLegalConsentWithdrawal(ctx, userID, legal.MethodTelegramUnlink, s.Now())
}

// Status describes whether the authenticated user must re-accept the current agreement.
type Status struct {
	UserAgreementVersion   string `json:"user_agreement_version"`
	RequiresReacceptance   bool   `json:"requires_reacceptance"`
	UserAgreementAccepted  bool   `json:"user_agreement_accepted"`
	PersonalDataConsentOK  bool   `json:"personal_data_consent_accepted"`
	PersonalDataConsentVer string `json:"personal_data_consent_version"`
}

// StatusForUser returns re-acceptance state. Existing users are not blocked unless the current edition requires it.
func (s *Service) StatusForUser(ctx context.Context, userID uuid.UUID) (Status, error) {
	ua, err := s.Store.GetCurrentLegalEdition(ctx, legal.TypeUserAgreement)
	if err != nil {
		return Status{}, err
	}
	accepted, err := s.Store.HasLegalAcceptance(ctx, userID, ua.ID)
	if err != nil {
		return Status{}, err
	}
	consent, err := s.Store.GetCurrentLegalEdition(ctx, legal.TypePersonalDataConsent)
	if err != nil {
		return Status{}, err
	}
	consentOK, err := s.Store.HasCurrentPersonalDataConsent(ctx, userID, consent.ID)
	if err != nil {
		return Status{}, err
	}
	requires := s.AcceptanceRequired && ua.RequiresReacceptance && !accepted
	return Status{
		UserAgreementVersion:   ua.Version,
		RequiresReacceptance:   requires,
		UserAgreementAccepted:  accepted,
		PersonalDataConsentOK:  consentOK,
		PersonalDataConsentVer: consent.Version,
	}, nil
}

// DocumentsAreDraft reports whether current catalog texts still contain operator placeholders.
func DocumentsAreDraft() bool {
	docs, err := legal.Load()
	if err != nil {
		return true
	}
	for _, d := range docs {
		if strings.Contains(d.Content, "[УКАЗАТЬ:") {
			return true
		}
	}
	return false
}

// Reaccept records explicit acceptance of the current user agreement.
func (s *Service) Reaccept(ctx context.Context, userID uuid.UUID, accepted bool, version string) error {
	if !accepted {
		return ErrAcceptanceRequired
	}
	current, err := s.Store.GetCurrentLegalEdition(ctx, legal.TypeUserAgreement)
	if err != nil {
		return err
	}
	version = strings.TrimSpace(version)
	if version != current.Version {
		if version != "" {
			if _, err := s.Store.GetLegalEdition(ctx, legal.TypeUserAgreement, version); err != nil {
				return ErrUnknownVersion
			}
			return ErrOutdatedVersion
		}
		return ErrUnknownVersion
	}
	return s.record(ctx, nil, userID, legal.TypeUserAgreement, version, legal.MethodReacceptCheckbox)
}

func (s *Service) record(ctx context.Context, tx pgx.Tx, userID uuid.UUID, docType, version, method string) error {
	edition, err := s.Store.GetLegalEdition(ctx, docType, version)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnknownVersion
		}
		return err
	}
	now := s.Now()
	acc := domain.LegalAcceptance{
		ID:                  uuid.New(),
		UserID:              userID,
		DocumentEditionID:   edition.ID,
		DocumentType:        edition.DocumentType,
		DocumentVersion:     edition.Version,
		DocumentContentHash: edition.ContentSHA256,
		AcceptedAt:          now,
		ConfirmationMethod:  method,
		CreatedAt:           now,
	}
	if tx != nil {
		return s.Store.InsertLegalAcceptanceTx(ctx, tx, acc)
	}
	return s.Store.InsertLegalAcceptance(ctx, acc)
}

// CurrentRegisterVersion returns the current user-agreement version for tests and clients.
func CurrentRegisterVersion() (string, error) {
	doc, err := legal.Current(legal.TypeUserAgreement)
	if err != nil {
		return "", err
	}
	return doc.Version, nil
}

// MustCurrentRegisterAcceptance is a helper for tests.
func MustCurrentRegisterAcceptance() (accepted bool, version string) {
	v, err := CurrentRegisterVersion()
	if err != nil {
		panic(fmt.Sprintf("legal catalog: %v", err))
	}
	return true, v
}

// CurrentConsentVersion returns the current personal-data consent version.
func CurrentConsentVersion() (string, error) {
	doc, err := legal.Current(legal.TypePersonalDataConsent)
	if err != nil {
		return "", err
	}
	return doc.Version, nil
}
