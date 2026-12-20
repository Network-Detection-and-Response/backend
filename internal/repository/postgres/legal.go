package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/legal"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrLegalEditionHashMismatch is returned when a stored edition was mutated without a version bump.
var ErrLegalEditionHashMismatch = errors.New("legal edition content hash mismatch")

// SyncLegalCatalog inserts current catalog editions and refuses silent content mutation.
func (s *Store) SyncLegalCatalog(ctx context.Context, docs []legal.Document) error {
	return s.WithinTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE legal_document_editions SET is_current = FALSE WHERE is_current = TRUE`); err != nil {
			return err
		}
		for _, doc := range docs {
			var existingHash, existingContent string
			err := tx.QueryRow(ctx, `
SELECT content, content_sha256 FROM legal_document_editions
WHERE document_type = $1 AND version = $2`, doc.Type, doc.Version).Scan(&existingContent, &existingHash)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil {
				if existingHash != doc.ContentSHA256 || legal.SHA256Hex([]byte(existingContent)) != existingHash {
					return fmt.Errorf("%w: %s %s", ErrLegalEditionHashMismatch, doc.Type, doc.Version)
				}
				_, err = tx.Exec(ctx, `
UPDATE legal_document_editions
SET is_current = TRUE,
    requires_reacceptance = $3,
    required_at_registration = $4,
    title = $5
WHERE document_type = $1 AND version = $2`,
					doc.Type, doc.Version, doc.RequiresReacceptance, doc.RequiredAtRegistration, doc.Title)
				if err != nil {
					return err
				}
				continue
			}
			effective, err := time.Parse("2006-01-02", doc.EffectiveDate)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `
INSERT INTO legal_document_editions (
    id, document_type, version, title, content, content_sha256, effective_at,
    is_current, requires_reacceptance, required_at_registration, created_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,TRUE,$8,$9, now())`,
				uuid.New(), doc.Type, doc.Version, doc.Title, doc.Content, doc.ContentSHA256, effective,
				doc.RequiresReacceptance, doc.RequiredAtRegistration)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// GetCurrentLegalEdition returns the current stored edition for a document type.
func (s *Store) GetCurrentLegalEdition(ctx context.Context, docType string) (domain.LegalDocumentEdition, error) {
	return scanEdition(s.pool.QueryRow(ctx, `
SELECT id, document_type, version, title, content, content_sha256, effective_at,
       is_current, requires_reacceptance, required_at_registration, created_at
FROM legal_document_editions
WHERE document_type = $1 AND is_current = TRUE`, docType))
}

// GetLegalEdition returns a stored edition by type and version.
func (s *Store) GetLegalEdition(ctx context.Context, docType, version string) (domain.LegalDocumentEdition, error) {
	return scanEdition(s.pool.QueryRow(ctx, `
SELECT id, document_type, version, title, content, content_sha256, effective_at,
       is_current, requires_reacceptance, required_at_registration, created_at
FROM legal_document_editions
WHERE document_type = $1 AND version = $2`, docType, version))
}

// InsertLegalAcceptance records acceptance. History rows are never updated.
func (s *Store) InsertLegalAcceptance(ctx context.Context, acc domain.LegalAcceptance) error {
	return s.InsertLegalAcceptanceTx(ctx, nil, acc)
}

// InsertLegalAcceptanceTx records acceptance inside an optional transaction.
func (s *Store) InsertLegalAcceptanceTx(ctx context.Context, tx pgx.Tx, acc domain.LegalAcceptance) error {
	_, err := querier(s, tx).Exec(ctx, `
INSERT INTO legal_acceptances (
    id, user_id, document_edition_id, document_type, document_version,
    document_content_hash, accepted_at, confirmation_method, created_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		acc.ID, acc.UserID, acc.DocumentEditionID, acc.DocumentType, acc.DocumentVersion,
		acc.DocumentContentHash, acc.AcceptedAt, acc.ConfirmationMethod, acc.CreatedAt)
	return err
}

// HasLegalAcceptance reports whether the user accepted the given edition.
func (s *Store) HasLegalAcceptance(ctx context.Context, userID, editionID uuid.UUID) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
SELECT EXISTS(
    SELECT 1 FROM legal_acceptances
    WHERE user_id = $1 AND document_edition_id = $2
)`, userID, editionID).Scan(&exists)
	return exists, err
}

// HasCurrentPersonalDataConsent reports whether the latest grant of the current consent
// edition is still in force after any later withdrawal.
func (s *Store) HasCurrentPersonalDataConsent(ctx context.Context, userID, editionID uuid.UUID) (bool, error) {
	var acceptedAt *time.Time
	err := s.pool.QueryRow(ctx, `
SELECT accepted_at FROM legal_acceptances
WHERE user_id = $1 AND document_edition_id = $2
ORDER BY accepted_at DESC
LIMIT 1`, userID, editionID).Scan(&acceptedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var withdrawnAt *time.Time
	err = s.pool.QueryRow(ctx, `
SELECT withdrawn_at FROM legal_consent_withdrawals
WHERE user_id = $1 AND document_type = 'personal_data_consent'
ORDER BY withdrawn_at DESC
LIMIT 1`, userID).Scan(&withdrawnAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return acceptedAt.After(*withdrawnAt), nil
}

// InsertLegalConsentWithdrawal records Telegram consent withdrawal. Acceptance rows stay intact.
func (s *Store) InsertLegalConsentWithdrawal(ctx context.Context, userID uuid.UUID, method string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO legal_consent_withdrawals (id, user_id, document_type, withdrawn_at, confirmation_method, created_at)
VALUES ($1,$2,'personal_data_consent',$3,$4,$3)`,
		uuid.New(), userID, at.UTC(), method)
	return err
}

// ListLegalAcceptancesByUser returns acceptance history for a user.
func (s *Store) ListLegalAcceptancesByUser(ctx context.Context, userID uuid.UUID) ([]domain.LegalAcceptance, error) {
	rows, err := s.pool.Query(ctx, `
SELECT id, user_id, document_edition_id, document_type, document_version,
       document_content_hash, accepted_at, confirmation_method, created_at
FROM legal_acceptances
WHERE user_id = $1
ORDER BY accepted_at ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.LegalAcceptance
	for rows.Next() {
		var a domain.LegalAcceptance
		if err := rows.Scan(
			&a.ID, &a.UserID, &a.DocumentEditionID, &a.DocumentType, &a.DocumentVersion,
			&a.DocumentContentHash, &a.AcceptedAt, &a.ConfirmationMethod, &a.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

type editionScanner interface {
	Scan(dest ...any) error
}

func scanEdition(row editionScanner) (domain.LegalDocumentEdition, error) {
	var e domain.LegalDocumentEdition
	err := row.Scan(
		&e.ID, &e.DocumentType, &e.Version, &e.Title, &e.Content, &e.ContentSHA256, &e.EffectiveAt,
		&e.IsCurrent, &e.RequiresReacceptance, &e.RequiredAtRegistration, &e.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.LegalDocumentEdition{}, pgx.ErrNoRows
	}
	return e, err
}
