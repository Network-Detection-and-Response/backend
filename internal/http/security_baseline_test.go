package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	httpapi "github.com/Network-Detection-and-Response/backend/internal/http"
	"github.com/Network-Detection-and-Response/backend/internal/realtime"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/Network-Detection-and-Response/backend/internal/service/flows"
	"github.com/Network-Detection-and-Response/backend/internal/service/incidents"
	"github.com/Network-Detection-and-Response/backend/internal/service/stats"
	telegramsvc "github.com/Network-Detection-and-Response/backend/internal/service/telegram"
	"github.com/Network-Detection-and-Response/backend/internal/service/topology"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

type baselineFlowStore struct{}

func (baselineFlowStore) ListRecentFlowsByOrg(ctx context.Context, orgID uuid.UUID, limit, offset int) ([]postgres.FlowListItem, int64, error) {
	_ = ctx
	_ = orgID
	_ = limit
	_ = offset
	return nil, 0, nil
}

func baselineRouter(t *testing.T) (http.Handler, string) {
	t.Helper()
	cfg := testAuthConfig()
	cfg.SensorAPIKey = "test-sensor-key"
	cfg.TelegramBotUsername = "ndr_baseline_bot"
	cfg.TelegramLinkTokenTTL = 10 * time.Minute
	authSvc := newTestAuthService(t)
	token := registerSession(t, authSvc)
	tgStore := newMemTelegramStore()
	tgSvc := telegramsvc.NewService(tgStore, cfg.TelegramBotUsername, cfg.TelegramLinkTokenTTL)
	tgSvc.ConsumeInTx = tgStore.consume

	id := uuid.New()
	incStore := &incidentMem{items: map[uuid.UUID]domain.Incident{
		id: {
			ID: id, OrganizationID: testPersonalOrgID, CreatedAt: time.Date(2026, 10, 9, 14, 30, 0, 0, time.UTC),
			SrcIP: netip.MustParseAddr("192.168.1.50"), DstIP: netip.MustParseAddr("10.0.0.5"),
			AttackClass: domain.AttackDDoS, Severity: domain.SeverityCritical, Status: domain.StatusOpen,
			MLConfidence: 0.9, AgentVerdict: "ddos", RecommendedAction: "check",
		},
	}}

	hub := realtime.NewHub(realtime.Config{
		AllowedOrigins: []string{testOrigin},
		ClientBuffer:   8,
		WriteWait:      2 * time.Second,
		PongWait:       3 * time.Second,
		PingPeriod:     time.Second,
	}, nil)
	t.Cleanup(hub.Shutdown)

	deps := httpapi.Dependencies{
		Config:          cfg,
		DB:              dbOK{},
		FlowEnqueuer:    &memQueue{},
		FlowListService: flows.NewService(baselineFlowStore{}),
		IncidentService: incidents.NewService(incStore),
		TopologyService: topology.NewService(&topoStore{}, cfg.AttackWindow, topology.Limits{
			MaxNodes:      cfg.TopologyMaxNodes,
			MaxEdges:      cfg.TopologyMaxEdges,
			DefaultWindow: cfg.TopologyDefaultWindow,
		}),
		StatsService:    stats.NewService(&statsStore{}),
		AuthService:     authSvc,
		TelegramService: tgSvc,
		Realtime:        hub,
	}
	wireTestHTTPBase(&deps)
	return httpapi.NewRouter(deps), token
}

func TestSecurityBaselineProtectedEndpointsRequireSession(t *testing.T) {
	r, token := baselineRouter(t)

	paths := []string{
		"/api/v1/incidents",
		"/api/v1/incidents/export",
		"/api/v1/topology",
		"/api/v1/stats/overview?period=24h",
		"/api/v1/stats/timeseries?period=1h",
		"/api/v1/flows",
		"/api/v1/telegram/link",
		"/api/v1/telegram/notification-settings",
	}
	for _, path := range paths {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without cookie: status=%d body=%s", path, w.Code, w.Body.String())
		}

		bad := withSessionCookie(httptest.NewRequest(http.MethodGet, path, nil), "not-a-valid-session")
		bw := httptest.NewRecorder()
		r.ServeHTTP(bw, bad)
		if bw.Code != http.StatusUnauthorized {
			t.Fatalf("%s invalid cookie: status=%d", path, bw.Code)
		}

		okReq := withSessionCookie(httptest.NewRequest(http.MethodGet, path, nil), token)
		ow := httptest.NewRecorder()
		r.ServeHTTP(ow, okReq)
		if ow.Code == http.StatusUnauthorized {
			t.Fatalf("%s with session got 401: %s", path, ow.Body.String())
		}
		if ow.Code >= 500 {
			t.Fatalf("%s with session server error: %d %s", path, ow.Code, ow.Body.String())
		}
	}
}

func TestSecurityBaselinePatchCSRFAndSession(t *testing.T) {
	r, token := baselineRouter(t)

	listReq := withSessionCookie(httptest.NewRequest(http.MethodGet, "/api/v1/incidents", nil), token)
	listW := httptest.NewRecorder()
	r.ServeHTTP(listW, listReq)
	if listW.Code != http.StatusOK {
		t.Fatalf("list status=%d", listW.Code)
	}
	var listBody map[string]any
	if err := json.Unmarshal(listW.Body.Bytes(), &listBody); err != nil {
		t.Fatal(err)
	}
	items := listBody["data"].(map[string]any)["items"].([]any)
	if len(items) < 1 {
		t.Fatal("expected seeded incident")
	}
	incidentID := items[0].(map[string]any)["incident_id"].(string)

	// No cookie → 401
	patchNoAuth := httptest.NewRequest(http.MethodPatch, "/api/v1/incidents/"+incidentID, bytes.NewBufferString(`{"status":"ACKNOWLEDGED"}`))
	patchNoAuth.Header.Set("Content-Type", "application/json")
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, patchNoAuth)
	if w1.Code != http.StatusUnauthorized {
		t.Fatalf("patch no auth status=%d", w1.Code)
	}

	// Session but missing Origin/Referer → CSRF 403
	patchNoCSRF := withSessionCookie(
		httptest.NewRequest(http.MethodPatch, "/api/v1/incidents/"+incidentID, bytes.NewBufferString(`{"status":"ACKNOWLEDGED"}`)),
		token,
	)
	patchNoCSRF.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, patchNoCSRF)
	if w2.Code != http.StatusForbidden {
		t.Fatalf("patch no csrf status=%d body=%s", w2.Code, w2.Body.String())
	}

	// Bad origin → 403
	patchBadOrigin := withSessionCookie(
		httptest.NewRequest(http.MethodPatch, "/api/v1/incidents/"+incidentID, bytes.NewBufferString(`{"status":"ACKNOWLEDGED"}`)),
		token,
	)
	patchBadOrigin.Header.Set("Content-Type", "application/json")
	patchBadOrigin.Header.Set("Origin", "http://evil.example")
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, patchBadOrigin)
	if w3.Code != http.StatusForbidden {
		t.Fatalf("patch bad origin status=%d", w3.Code)
	}

	// Session + allow-listed Origin → success
	patchOK := withCSRFOrigin(withSessionCookie(
		httptest.NewRequest(http.MethodPatch, "/api/v1/incidents/"+incidentID, bytes.NewBufferString(`{"status":"ACKNOWLEDGED"}`)),
		token,
	))
	patchOK.Header.Set("Content-Type", "application/json")
	w4 := httptest.NewRecorder()
	r.ServeHTTP(w4, patchOK)
	if w4.Code != http.StatusOK {
		t.Fatalf("patch ok status=%d body=%s", w4.Code, w4.Body.String())
	}
}

func TestSecurityBaselineSensorFlowsUnaffected(t *testing.T) {
	r, _ := baselineRouter(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/flows", strings.NewReader(sampleBody()))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Sensor-API-Key", "test-sensor-key")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("sensor with key status=%d body=%s", w.Code, w.Body.String())
	}

	noKey := httptest.NewRequest(http.MethodPost, "/api/v1/flows", strings.NewReader(sampleBody()))
	noKey.Header.Set("Content-Type", "application/json")
	nw := httptest.NewRecorder()
	r.ServeHTTP(nw, noKey)
	if nw.Code != http.StatusUnauthorized {
		t.Fatalf("sensor without key status=%d", nw.Code)
	}
}

func TestSecurityBaselineHealthPublic(t *testing.T) {
	r, _ := baselineRouter(t)
	for _, path := range []string{"/healthz", "/readyz"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s status=%d", path, w.Code)
		}
	}
}

func TestSecurityBaselineWebSocketAuth(t *testing.T) {
	cfg := testAuthConfig()
	authSvc := newTestAuthService(t)
	token := registerSession(t, authSvc)
	hub := realtime.NewHub(realtime.Config{
		AllowedOrigins: []string{testOrigin},
		ClientBuffer:   4,
		WriteWait:      2 * time.Second,
		PongWait:       3 * time.Second,
		PingPeriod:     time.Second,
	}, nil)
	defer hub.Shutdown()

	deps := httpapi.Dependencies{
		Config:       cfg,
		DB:           dbOK{},
		FlowEnqueuer: &memQueue{},
		AuthService:  authSvc,
		Realtime:     hub,
	}
	wireTestHTTPBase(&deps)
	srv := httptest.NewServer(httpapi.NewRouter(deps))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/stream"
	_, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth dial want 401, err=%v resp=%v", err, resp)
	}

	header := http.Header{}
	header.Set("Cookie", testCookieName+"="+token)
	header.Set("Origin", testOrigin)
	conn, resp2, err := websocket.DefaultDialer.Dial(wsURL, header)
	if err != nil {
		t.Fatalf("authed dial: %v status=%v", err, resp2)
	}
	_ = conn.Close()
}
