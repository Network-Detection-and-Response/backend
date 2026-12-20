package domain

import (
	"time"

	"github.com/google/uuid"
)

// LegalDocumentEdition is a stored snapshot of a published legal document revision.
type LegalDocumentEdition struct {
	ID                     uuid.UUID
	DocumentType           string
	Version                string
	Title                  string
	Content                string
	ContentSHA256          string
	EffectiveAt            time.Time
	IsCurrent              bool
	RequiresReacceptance   bool
	RequiredAtRegistration bool
	CreatedAt              time.Time
}

// LegalAcceptance records that a user accepted a specific document edition.
type LegalAcceptance struct {
	ID                  uuid.UUID
	UserID              uuid.UUID
	DocumentEditionID   uuid.UUID
	DocumentType        string
	DocumentVersion     string
	DocumentContentHash string
	AcceptedAt          time.Time
	ConfirmationMethod  string
	CreatedAt           time.Time
}
