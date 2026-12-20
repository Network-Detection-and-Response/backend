package legal

import (
	"context"
	"sync"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/legal"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MemoryStore is an in-memory legal store for unit tests.
type MemoryStore struct {
	mu          sync.Mutex
	editions     map[string]domain.LegalDocumentEdition
	acceptances  []domain.LegalAcceptance
	withdrawals  map[uuid.UUID]time.Time
}

// NewMemoryStore creates an empty memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		editions:    map[string]domain.LegalDocumentEdition{},
		withdrawals: map[uuid.UUID]time.Time{},
	}
}

func editionKey(docType, version string) string { return docType + "@" + version }
func (m *MemoryStore) SyncLegalCatalog(ctx context.Context, docs []legal.Document) error {
	_ = ctx
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, e := range m.editions {
		e.IsCurrent = false
		m.editions[k] = e
	}
	now := time.Now().UTC()
	for _, doc := range docs {
		key := editionKey(doc.Type, doc.Version)
		if existing, ok := m.editions[key]; ok {
			if existing.ContentSHA256 != doc.ContentSHA256 || legal.SHA256Hex([]byte(existing.Content)) != existing.ContentSHA256 {
				return ErrEditionHashMismatch
			}
			existing.IsCurrent = true
			existing.RequiresReacceptance = doc.RequiresReacceptance
			existing.RequiredAtRegistration = doc.RequiredAtRegistration
			existing.Title = doc.Title
			m.editions[key] = existing
			continue
		}
		effective, _ := time.Parse("2006-01-02", doc.EffectiveDate)
		m.editions[key] = domain.LegalDocumentEdition{
			ID:                     uuid.New(),
			DocumentType:           doc.Type,
			Version:                doc.Version,
			Title:                  doc.Title,
			Content:                doc.Content,
			ContentSHA256:          doc.ContentSHA256,
			EffectiveAt:            effective,
			IsCurrent:              true,
			RequiresReacceptance:   doc.RequiresReacceptance,
			RequiredAtRegistration: doc.RequiredAtRegistration,
			CreatedAt:              now,
		}
	}
	return nil
}

func (m *MemoryStore) GetCurrentLegalEdition(ctx context.Context, docType string) (domain.LegalDocumentEdition, error) {
	_ = ctx
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.editions {
		if e.DocumentType == docType && e.IsCurrent {
			return e, nil
		}
	}
	return domain.LegalDocumentEdition{}, pgx.ErrNoRows
}

func (m *MemoryStore) GetLegalEdition(ctx context.Context, docType, version string) (domain.LegalDocumentEdition, error) {
	_ = ctx
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.editions[editionKey(docType, version)]
	if !ok {
		return domain.LegalDocumentEdition{}, pgx.ErrNoRows
	}
	return e, nil
}

func (m *MemoryStore) InsertLegalAcceptance(ctx context.Context, acc domain.LegalAcceptance) error {
	return m.InsertLegalAcceptanceTx(ctx, nil, acc)
}

func (m *MemoryStore) InsertLegalAcceptanceTx(ctx context.Context, tx pgx.Tx, acc domain.LegalAcceptance) error {
	_ = ctx
	_ = tx
	m.mu.Lock()
	defer m.mu.Unlock()
	m.acceptances = append(m.acceptances, acc)
	return nil
}

func (m *MemoryStore) HasLegalAcceptance(ctx context.Context, userID, editionID uuid.UUID) (bool, error) {
	_ = ctx
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.acceptances {
		if a.UserID == userID && a.DocumentEditionID == editionID {
			return true, nil
		}
	}
	return false, nil
}

func (m *MemoryStore) HasCurrentPersonalDataConsent(ctx context.Context, userID, editionID uuid.UUID) (bool, error) {
	_ = ctx
	m.mu.Lock()
	defer m.mu.Unlock()
	var latest time.Time
	found := false
	for _, a := range m.acceptances {
		if a.UserID == userID && a.DocumentEditionID == editionID {
			if !found || a.AcceptedAt.After(latest) {
				latest = a.AcceptedAt
				found = true
			}
		}
	}
	if !found {
		return false, nil
	}
	if withdrawn, ok := m.withdrawals[userID]; ok && !latest.After(withdrawn) {
		return false, nil
	}
	return true, nil
}

func (m *MemoryStore) InsertLegalConsentWithdrawal(ctx context.Context, userID uuid.UUID, method string, at time.Time) error {
	_ = ctx
	_ = method
	m.mu.Lock()
	defer m.mu.Unlock()
	m.withdrawals[userID] = at.UTC()
	return nil
}

func (m *MemoryStore) ListLegalAcceptancesByUser(ctx context.Context, userID uuid.UUID) ([]domain.LegalAcceptance, error) {
	_ = ctx
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.LegalAcceptance
	for _, a := range m.acceptances {
		if a.UserID == userID {
			out = append(out, a)
		}
	}
	return out, nil
}

// SeedHistoricalEdition inserts a non-current edition for tests.
func (m *MemoryStore) SeedHistoricalEdition(e domain.LegalDocumentEdition) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.IsCurrent = false
	m.editions[editionKey(e.DocumentType, e.Version)] = e
}

// Acceptances returns a snapshot of stored acceptances (tests).
func (m *MemoryStore) Acceptances() []domain.LegalAcceptance {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]domain.LegalAcceptance, len(m.acceptances))
	copy(out, m.acceptances)
	return out
}
