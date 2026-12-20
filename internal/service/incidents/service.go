package incidents

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/Network-Detection-and-Response/backend/internal/timewindow"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrNotFound   = errors.New("incident not found")
	ErrValidation = errors.New("validation error")
	ErrConflict   = errors.New("status transition conflict")
)

// Store is the persistence surface for incident queries.
type Store interface {
	ListIncidents(ctx context.Context, f postgres.IncidentListFilter) ([]domain.Incident, int64, error)
	GetIncidentByOrgAndID(ctx context.Context, orgID, id uuid.UUID) (domain.Incident, error)
	UpdateIncidentStatusInOrg(ctx context.Context, orgID, id uuid.UUID, status string) (domain.Incident, error)
}

// Service implements incident read/update use cases.
type Service struct {
	store Store
	now   func() time.Time
}

func NewService(store Store) *Service {
	return &Service{store: store, now: time.Now}
}

// NewServiceWithClock is used by tests that need a fixed UTC clock for window filters.
func NewServiceWithClock(store Store, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{store: store, now: now}
}

// ListQuery is a validated list request.
type ListQuery struct {
	OrganizationID uuid.UUID
	Page           int
	PageSize       int
	Severity       string
	Status         string
	// Window is a named range: 15m|1h|6h|24h|7d|all. Empty keeps legacy since/until behavior.
	Window string
	Since  string
	Until  string
}

// ListResult is a paginated page.
type ListResult struct {
	Items    []domain.Incident
	Page     int
	PageSize int
	Total    int64
}

const (
	listPageSizeCap = 100 // API_CONTRACTS: cap page_size at 100
	// MaxExportRows caps CSV downloads so a single request cannot dump the whole table.
	MaxExportRows = 5000
)

func (s *Service) buildFilter(q ListQuery) (postgres.IncidentListFilter, int, int, error) {
	page := q.Page
	if page < 1 {
		page = 1
	}
	pageSize := q.PageSize
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > listPageSizeCap {
		pageSize = listPageSizeCap
	}

	if q.OrganizationID == uuid.Nil {
		return postgres.IncidentListFilter{}, 0, 0, fmt.Errorf("%w: organization_id is required", ErrValidation)
	}
	f := postgres.IncidentListFilter{OrganizationID: q.OrganizationID, Page: page, PageSize: pageSize}
	if q.Severity != "" {
		if _, ok := domain.ValidSeverities[q.Severity]; !ok {
			return f, 0, 0, fmt.Errorf("%w: invalid severity", ErrValidation)
		}
		sev := q.Severity
		f.Severity = &sev
	}
	if q.Status != "" {
		if _, ok := domain.ValidStatuses[q.Status]; !ok {
			return f, 0, 0, fmt.Errorf("%w: invalid status", ErrValidation)
		}
		st := q.Status
		f.Status = &st
	}
	if q.Window != "" {
		dur, all, err := timewindow.Parse(q.Window, 0)
		if err != nil {
			return f, 0, 0, fmt.Errorf("%w: %s", ErrValidation, err.Error())
		}
		if !all {
			now := s.now().UTC()
			since := now.Add(-dur)
			f.Since = &since
		}
		// Named window owns the lower bound; ignore absolute since when window is set.
	} else if q.Since != "" {
		t, err := time.Parse(time.RFC3339, q.Since)
		if err != nil {
			return f, 0, 0, fmt.Errorf("%w: since must be RFC3339", ErrValidation)
		}
		t = t.UTC()
		f.Since = &t
	}
	if q.Until != "" {
		t, err := time.Parse(time.RFC3339, q.Until)
		if err != nil {
			return f, 0, 0, fmt.Errorf("%w: until must be RFC3339", ErrValidation)
		}
		t = t.UTC()
		f.Until = &t
	}
	if f.Since != nil && f.Until != nil && f.Until.Before(*f.Since) {
		return f, 0, 0, fmt.Errorf("%w: until must be >= since", ErrValidation)
	}
	return f, page, pageSize, nil
}

func (s *Service) List(ctx context.Context, q ListQuery) (ListResult, error) {
	f, page, pageSize, err := s.buildFilter(q)
	if err != nil {
		return ListResult{}, err
	}

	items, total, err := s.store.ListIncidents(ctx, f)
	if err != nil {
		return ListResult{}, err
	}
	return ListResult{Items: items, Page: page, PageSize: pageSize, Total: total}, nil
}

// ExportResult is a bounded incident dump for CSV download.
type ExportResult struct {
	Items     []domain.Incident
	Total     int64
	Truncated bool
}

// Export loads matching incidents up to MaxExportRows (paginated via store).
func (s *Service) Export(ctx context.Context, q ListQuery) (ExportResult, error) {
	q.Page = 1
	q.PageSize = listPageSizeCap
	f, _, pageSize, err := s.buildFilter(q)
	if err != nil {
		return ExportResult{}, err
	}

	var all []domain.Incident
	var total int64
	for {
		f.Page = q.Page
		f.PageSize = pageSize
		items, t, err := s.store.ListIncidents(ctx, f)
		if err != nil {
			return ExportResult{}, err
		}
		total = t
		if len(items) == 0 {
			break
		}
		all = append(all, items...)
		if len(all) >= int(total) {
			break
		}
		if len(all) >= MaxExportRows {
			all = all[:MaxExportRows]
			return ExportResult{Items: all, Total: total, Truncated: total > int64(MaxExportRows)}, nil
		}
		if len(items) < pageSize {
			break
		}
		q.Page++
	}
	if all == nil {
		all = []domain.Incident{}
	}
	return ExportResult{Items: all, Total: total, Truncated: false}, nil
}

func (s *Service) Get(ctx context.Context, orgID, id uuid.UUID) (domain.Incident, error) {
	inc, err := s.store.GetIncidentByOrgAndID(ctx, orgID, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Incident{}, ErrNotFound
	}
	return inc, err
}

func (s *Service) PatchStatus(ctx context.Context, orgID, id uuid.UUID, newStatus string) (domain.Incident, error) {
	inc, err := s.store.GetIncidentByOrgAndID(ctx, orgID, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Incident{}, ErrNotFound
	}
	if err != nil {
		return domain.Incident{}, err
	}
	if err := domain.CanTransitionStatus(inc.Status, newStatus); err != nil {
		if _, ok := domain.PatchableStatuses[newStatus]; !ok {
			return domain.Incident{}, fmt.Errorf("%w: %s", ErrValidation, err.Error())
		}
		return domain.Incident{}, fmt.Errorf("%w: %s", ErrConflict, err.Error())
	}
	updated, err := s.store.UpdateIncidentStatusInOrg(ctx, orgID, id, newStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Incident{}, ErrNotFound
	}
	return updated, err
}
