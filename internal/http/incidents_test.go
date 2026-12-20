package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	httpapi "github.com/Network-Detection-and-Response/backend/internal/http"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	authsvc "github.com/Network-Detection-and-Response/backend/internal/service/auth"
	"github.com/Network-Detection-and-Response/backend/internal/service/incidents"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type incidentMem struct {
	items map[uuid.UUID]domain.Incident
}

func (m *incidentMem) ListIncidents(ctx context.Context, f postgres.IncidentListFilter) ([]domain.Incident, int64, error) {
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

func (m *incidentMem) GetIncidentByOrgAndID(ctx context.Context, orgID, id uuid.UUID) (domain.Incident, error) {
	_ = ctx
	inc, ok := m.items[id]
	if !ok || inc.OrganizationID != orgID {
		return domain.Incident{}, pgx.ErrNoRows
	}
	return inc, nil
}

func (m *incidentMem) UpdateIncidentStatusInOrg(ctx context.Context, orgID, id uuid.UUID, status string) (domain.Incident, error) {
	_ = ctx
	inc, ok := m.items[id]
	if !ok || inc.OrganizationID != orgID {
		return domain.Incident{}, pgx.ErrNoRows
	}
	inc.Status = status
	m.items[id] = inc
	return inc, nil
}

func incidentsRouter(t *testing.T, store *incidentMem) (http.Handler, *authsvc.Service) {
	t.Helper()
	cfg := testAuthConfig()
	authSvc := newTestAuthService(t)
	deps := httpapi.Dependencies{
		Config:          cfg,
		DB:              dbOK{},
		FlowEnqueuer:    &memQueue{},
		IncidentService: incidents.NewService(store),
		AuthService:     authSvc,
	}
	wireTestHTTPBase(&deps)
	return httpapi.NewRouter(deps), authSvc
}

func TestIncidentsListPaginationValidation(t *testing.T) {
	r, authSvc := incidentsRouter(t, &incidentMem{items: map[uuid.UUID]domain.Incident{}})
	token := registerSession(t, authSvc)
	req := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/incidents?page=0", nil), token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestIncidentsListAndGetAndPatch(t *testing.T) {
	id := uuid.New()
	flowID := uuid.New()
	store := &incidentMem{items: map[uuid.UUID]domain.Incident{
		id: {
			ID: id, OrganizationID: testPersonalOrgID, FlowID: &flowID, CreatedAt: time.Date(2026, 10, 9, 14, 30, 0, 0, time.UTC),
			SrcIP: netip.MustParseAddr("192.168.1.50"), DstIP: netip.MustParseAddr("10.0.0.5"),
			AttackClass: domain.AttackDDoS, Severity: domain.SeverityCritical, Status: domain.StatusOpen,
			MLConfidence: 0.9, AgentVerdict: "ddos", RecommendedAction: "check",
			ContextSummary: json.RawMessage(`{"attack_class":"DDoS","attack_probability":0.9,"whitelist_matched":false}`),
			Flow: &domain.IncidentFlow{
				SensorID: "s1", Protocol: "TCP", SrcPort: 12345, DstPort: 80,
				TotalPackets: 10, TotalBytes: 100, DurationMs: 50,
				ObservedAt: time.Date(2026, 10, 9, 14, 29, 0, 0, time.UTC),
				TCPFlags:   domain.TCPFlags{SYN: 1, ACK: 2, RST: 0},
			},
		},
	}}
	r, authSvc := incidentsRouter(t, store)
	token := registerSession(t, authSvc)

	listReq := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/incidents?severity=CRITICAL&status=OPEN", nil), token)
	listW := httptest.NewRecorder()
	r.ServeHTTP(listW, listReq)
	if listW.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", listW.Code, listW.Body.String())
	}
	var listBody map[string]any
	if err := json.Unmarshal(listW.Body.Bytes(), &listBody); err != nil {
		t.Fatal(err)
	}
	data := listBody["data"].(map[string]any)
	if int(data["total"].(float64)) != 1 {
		t.Fatalf("total=%v", data["total"])
	}
	items := data["items"].([]any)
	item0 := items[0].(map[string]any)
	if _, ok := item0["context_summary"]; !ok {
		t.Fatalf("list missing context_summary: %#v", item0)
	}
	flowObj, ok := item0["flow"].(map[string]any)
	if !ok || flowObj["protocol"] != "TCP" {
		t.Fatalf("list missing flow: %#v", item0["flow"])
	}

	getReq := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/incidents/"+id.String(), nil), token)
	getW := httptest.NewRecorder()
	r.ServeHTTP(getW, getReq)
	if getW.Code != http.StatusOK {
		t.Fatalf("get status=%d", getW.Code)
	}

	patchBody := bytes.NewBufferString(`{"status":"ACKNOWLEDGED"}`)
	patchReq := withCSRFOrigin(withSessionCookie(
		httptest.NewRequest(http.MethodPatch, "/api/v1/incidents/"+id.String(), patchBody), token,
	))
	patchReq.Header.Set("Content-Type", "application/json")
	patchW := httptest.NewRecorder()
	r.ServeHTTP(patchW, patchReq)
	if patchW.Code != http.StatusOK {
		t.Fatalf("patch status=%d body=%s", patchW.Code, patchW.Body.String())
	}

	bad := bytes.NewBufferString(`{"status":"OPEN"}`)
	badReq := withCSRFOrigin(withSessionCookie(
		httptest.NewRequest(http.MethodPatch, "/api/v1/incidents/"+id.String(), bad), token,
	))
	badReq.Header.Set("Content-Type", "application/json")
	badW := httptest.NewRecorder()
	r.ServeHTTP(badW, badReq)
	if badW.Code != http.StatusBadRequest && badW.Code != http.StatusConflict {
		t.Fatalf("invalid transition status=%d", badW.Code)
	}

	missing := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/incidents/"+uuid.New().String(), nil), token)
	missW := httptest.NewRecorder()
	r.ServeHTTP(missW, missing)
	if missW.Code != http.StatusNotFound {
		t.Fatalf("missing status=%d", missW.Code)
	}
}

func TestIncidentsRejectsInvalidFilter(t *testing.T) {
	r, authSvc := incidentsRouter(t, &incidentMem{items: map[uuid.UUID]domain.Incident{}})
	token := registerSession(t, authSvc)
	req := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/incidents?severity=NOPE", nil), token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d", w.Code)
	}
}

func TestIncidentsExportCSV(t *testing.T) {
	id := uuid.New()
	mac := "00:11:22:33:44:55"
	store := &incidentMem{items: map[uuid.UUID]domain.Incident{
		id: {
			ID: id, OrganizationID: testPersonalOrgID, CreatedAt: time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC),
			SrcIP: netip.MustParseAddr("10.0.0.1"), SrcMAC: &mac,
			DstIP: netip.MustParseAddr("10.0.0.2"),
			AttackClass: domain.AttackDDoS, Severity: domain.SeverityCritical, Status: domain.StatusOpen,
			MLConfidence: 0.91, AgentVerdict: "DDoS подтверждён", RecommendedAction: "Изолировать узел",
		},
	}}
	r, authSvc := incidentsRouter(t, store)
	token := registerSession(t, authSvc)

	req := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/incidents/export?severity=CRITICAL&status=OPEN", nil), token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	ct := w.Header().Get("Content-Type")
	if ct != "text/csv; charset=utf-8" {
		t.Fatalf("Content-Type=%q", ct)
	}
	cd := w.Header().Get("Content-Disposition")
	if cd == "" || !bytes.Contains([]byte(cd), []byte("incidents_")) || !bytes.Contains([]byte(cd), []byte(".csv")) {
		t.Fatalf("Content-Disposition=%q", cd)
	}
	body := w.Body.Bytes()
	if len(body) < 3 || body[0] != 0xEF || body[1] != 0xBB || body[2] != 0xBF {
		t.Fatalf("missing UTF-8 BOM")
	}
	text := string(body[3:])
	if !bytes.Contains(body, []byte("incident_id")) {
		t.Fatalf("missing header: %s", text)
	}
	if !bytes.Contains(body, []byte(id.String())) {
		t.Fatalf("missing incident id in CSV")
	}
	if !bytes.Contains(body, []byte("DDoS подтверждён")) {
		t.Fatalf("missing cyrillic verdict: %s", text)
	}
	if w.Header().Get("X-Export-Returned") != "1" {
		t.Fatalf("X-Export-Returned=%s", w.Header().Get("X-Export-Returned"))
	}
}

func TestIncidentsExportCSVValidation(t *testing.T) {
	r, authSvc := incidentsRouter(t, &incidentMem{items: map[uuid.UUID]domain.Incident{}})
	token := registerSession(t, authSvc)
	req := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/incidents/export?severity=NOPE", nil), token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	// Must be JSON error envelope, not an empty CSV download.
	if !bytes.Contains(w.Body.Bytes(), []byte(`"error"`)) {
		t.Fatalf("expected JSON error, got %s", w.Body.String())
	}
}

func TestIncidentsListWindowFilter(t *testing.T) {
	now := time.Now().UTC()
	freshID := uuid.New()
	staleID := uuid.New()
	store := &incidentMem{items: map[uuid.UUID]domain.Incident{
		freshID: {
			ID: freshID, OrganizationID: testPersonalOrgID, CreatedAt: now.Add(-5 * time.Minute),
			SrcIP: netip.MustParseAddr("10.0.0.1"), DstIP: netip.MustParseAddr("10.0.0.2"),
			AttackClass: domain.AttackDDoS, Severity: domain.SeverityCritical, Status: domain.StatusOpen,
			MLConfidence: 0.9, AgentVerdict: "v", RecommendedAction: "a",
		},
		staleID: {
			ID: staleID, OrganizationID: testPersonalOrgID, CreatedAt: now.Add(-3 * time.Hour),
			SrcIP: netip.MustParseAddr("10.0.0.3"), DstIP: netip.MustParseAddr("10.0.0.4"),
			AttackClass: domain.AttackPortScan, Severity: domain.SeverityLow, Status: domain.StatusOpen,
			MLConfidence: 0.5, AgentVerdict: "v", RecommendedAction: "a",
		},
	}}
	r, authSvc := incidentsRouter(t, store)
	token := registerSession(t, authSvc)

	listTotal := func(t *testing.T, path string) int {
		t.Helper()
		req := withSessionCookie(httptest.NewRequest(http.MethodGet, path, nil), token)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, w.Code, w.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		data := body["data"].(map[string]any)
		return int(data["total"].(float64))
	}

	if got := listTotal(t, "/api/v1/incidents?window=15m"); got != 1 {
		t.Fatalf("15m total=%d", got)
	}
	if got := listTotal(t, "/api/v1/incidents?window=all"); got != 2 {
		t.Fatalf("all total=%d", got)
	}
	if got := listTotal(t, "/api/v1/incidents"); got != 2 {
		t.Fatalf("missing window total=%d", got)
	}
	if got := listTotal(t, "/api/v1/incidents?window=1h&severity=CRITICAL&status=OPEN"); got != 1 {
		t.Fatalf("combined filters total=%d", got)
	}

	bad := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/incidents?window=nope", nil), token)
	badW := httptest.NewRecorder()
	r.ServeHTTP(badW, bad)
	if badW.Code != http.StatusBadRequest {
		t.Fatalf("invalid window status=%d", badW.Code)
	}
}
