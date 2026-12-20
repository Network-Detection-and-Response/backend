package incidents_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/Network-Detection-and-Response/backend/internal/service/incidents"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var testOrgID = uuid.MustParse("00000000-0000-4000-8000-000000000099")

type memStore struct {
	items map[uuid.UUID]domain.Incident
}

func newMemStore(incs ...domain.Incident) *memStore {
	m := &memStore{items: map[uuid.UUID]domain.Incident{}}
	for _, inc := range incs {
		m.items[inc.ID] = inc
	}
	return m
}

func (m *memStore) ListIncidents(ctx context.Context, f postgres.IncidentListFilter) ([]domain.Incident, int64, error) {
	var out []domain.Incident
	for _, inc := range m.items {
		if f.OrganizationID != uuid.Nil && inc.OrganizationID != f.OrganizationID {
			continue
		}
		if f.Severity != nil && inc.Severity != *f.Severity {
			continue
		}
		if f.Status != nil && inc.Status != *f.Status {
			continue
		}
		created := inc.CreatedAt.UTC()
		if f.Since != nil && created.Before(f.Since.UTC()) {
			continue
		}
		if f.Until != nil && created.After(f.Until.UTC()) {
			continue
		}
		out = append(out, inc)
	}
	return out, int64(len(out)), nil
}

func (m *memStore) GetIncidentByOrgAndID(ctx context.Context, orgID, id uuid.UUID) (domain.Incident, error) {
	_ = ctx
	inc, ok := m.items[id]
	if !ok || inc.OrganizationID != orgID {
		return domain.Incident{}, pgx.ErrNoRows
	}
	return inc, nil
}

func (m *memStore) UpdateIncidentStatusInOrg(ctx context.Context, orgID, id uuid.UUID, status string) (domain.Incident, error) {
	_ = ctx
	inc, ok := m.items[id]
	if !ok || inc.OrganizationID != orgID {
		return domain.Incident{}, pgx.ErrNoRows
	}
	inc.Status = status
	m.items[id] = inc
	return inc, nil
}

func sampleIncident(status, severity string) domain.Incident {
	return domain.Incident{
		ID: uuid.New(), OrganizationID: testOrgID, CreatedAt: time.Now().UTC(),
		SrcIP: netip.MustParseAddr("1.1.1.1"), DstIP: netip.MustParseAddr("2.2.2.2"),
		AttackClass: domain.AttackPortScan, Severity: severity, Status: status,
		MLConfidence: 0.7, AgentVerdict: "v", RecommendedAction: "a",
	}
}

func TestListCapsHugePageSize(t *testing.T) {
	svc := incidents.NewService(newMemStore())
	res, err := svc.List(context.Background(), incidents.ListQuery{OrganizationID: testOrgID, Page: 1, PageSize: 101})
	if err != nil {
		t.Fatal(err)
	}
	if res.PageSize != 100 {
		t.Fatalf("page_size=%d want 100", res.PageSize)
	}
}

func TestExportRespectsFilters(t *testing.T) {
	crit := sampleIncident(domain.StatusOpen, domain.SeverityCritical)
	low := sampleIncident(domain.StatusOpen, domain.SeverityLow)
	svc := incidents.NewService(newMemStore(crit, low))

	res, err := svc.Export(context.Background(), incidents.ListQuery{OrganizationID: testOrgID, Severity: domain.SeverityCritical})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 1 || res.Items[0].ID != crit.ID {
		t.Fatalf("items=%v", res.Items)
	}
	if res.Truncated {
		t.Fatal("unexpected truncation")
	}
}

func TestExportRejectsInvalidSeverity(t *testing.T) {
	svc := incidents.NewService(newMemStore())
	_, err := svc.Export(context.Background(), incidents.ListQuery{OrganizationID: testOrgID, Severity: "NOPE"})
	if err == nil || !errors.Is(err, incidents.ErrValidation) {
		t.Fatalf("err=%v", err)
	}
}

func TestPatchStatusTransition(t *testing.T) {
	inc := sampleIncident(domain.StatusOpen, domain.SeverityHigh)
	svc := incidents.NewService(newMemStore(inc))
	updated, err := svc.PatchStatus(context.Background(), testOrgID, inc.ID, domain.StatusAcknowledged)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != domain.StatusAcknowledged {
		t.Fatalf("status=%s", updated.Status)
	}
	_, err = svc.PatchStatus(context.Background(), testOrgID, inc.ID, domain.StatusOpen)
	if err == nil {
		t.Fatal("OPEN patch must fail")
	}
}

func TestListWindowFiltersByCreatedAt(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	fresh := sampleIncident(domain.StatusOpen, domain.SeverityCritical)
	fresh.CreatedAt = now.Add(-10 * time.Minute)
	stale := sampleIncident(domain.StatusOpen, domain.SeverityCritical)
	stale.CreatedAt = now.Add(-2 * time.Hour)
	edge := sampleIncident(domain.StatusOpen, domain.SeverityHigh)
	edge.CreatedAt = now.Add(-1 * time.Hour) // exact 1h boundary: created_at >= since

	svc := incidents.NewServiceWithClock(newMemStore(fresh, stale, edge), func() time.Time { return now })

	cases := []struct {
		window string
		want   int
	}{
		{"15m", 1},
		{"1h", 2},
		{"6h", 3},
		{"24h", 3},
		{"7d", 3},
		{"all", 3},
		{"", 3}, // missing window = no time restriction
	}
	for _, tc := range cases {
		res, err := svc.List(context.Background(), incidents.ListQuery{OrganizationID: testOrgID, Page: 1, PageSize: 20, Window: tc.window})
		if err != nil {
			t.Fatalf("window=%q: %v", tc.window, err)
		}
		if int(res.Total) != tc.want {
			t.Fatalf("window=%q total=%d want %d", tc.window, res.Total, tc.want)
		}
	}
}

func TestListWindowInvalid(t *testing.T) {
	svc := incidents.NewService(newMemStore())
	_, err := svc.List(context.Background(), incidents.ListQuery{OrganizationID: testOrgID, Window: "nope"})
	if err == nil || !errors.Is(err, incidents.ErrValidation) {
		t.Fatalf("err=%v", err)
	}
}

func TestListWindowWithSeverityAndStatus(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	match := sampleIncident(domain.StatusOpen, domain.SeverityCritical)
	match.CreatedAt = now.Add(-5 * time.Minute)
	wrongSev := sampleIncident(domain.StatusOpen, domain.SeverityLow)
	wrongSev.CreatedAt = now.Add(-5 * time.Minute)
	wrongStatus := sampleIncident(domain.StatusResolved, domain.SeverityCritical)
	wrongStatus.CreatedAt = now.Add(-5 * time.Minute)
	tooOld := sampleIncident(domain.StatusOpen, domain.SeverityCritical)
	tooOld.CreatedAt = now.Add(-2 * time.Hour)

	svc := incidents.NewServiceWithClock(
		newMemStore(match, wrongSev, wrongStatus, tooOld),
		func() time.Time { return now },
	)
	res, err := svc.List(context.Background(), incidents.ListQuery{
		OrganizationID: testOrgID,
		Page:           1, PageSize: 20,
		Window:   "1h",
		Severity: domain.SeverityCritical,
		Status:   domain.StatusOpen,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 1 || len(res.Items) != 1 || res.Items[0].ID != match.ID {
		t.Fatalf("got total=%d items=%v", res.Total, res.Items)
	}
}

func TestListWindowBoundaryInclusive(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	exact := sampleIncident(domain.StatusOpen, domain.SeverityMedium)
	exact.CreatedAt = now.Add(-15 * time.Minute)
	justBefore := sampleIncident(domain.StatusOpen, domain.SeverityMedium)
	justBefore.CreatedAt = now.Add(-15*time.Minute - time.Nanosecond)

	svc := incidents.NewServiceWithClock(newMemStore(exact, justBefore), func() time.Time { return now })
	res, err := svc.List(context.Background(), incidents.ListQuery{OrganizationID: testOrgID, Page: 1, PageSize: 20, Window: "15m"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 1 || res.Items[0].ID != exact.ID {
		t.Fatalf("boundary filter failed: total=%d", res.Total)
	}
}
