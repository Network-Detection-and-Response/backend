package telegram_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	tgbot "github.com/Network-Detection-and-Response/backend/internal/telegram"
	"github.com/google/uuid"
)

func TestSendMessageResultSuccessAnd429RetryAfter(t *testing.T) {
	var saw429 bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/sendMessage") {
			http.NotFound(w, r)
			return
		}
		if !saw429 {
			saw429 = true
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":          false,
				"error_code":  429,
				"description": "Too Many Requests: retry after 7",
				"parameters":   map[string]any{"retry_after": 7},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"result": map[string]any{"message_id": 55},
		})
	}))
	defer srv.Close()

	api := tgbot.NewAPI(srv.URL, "SECRET", 2*time.Second)
	_, err := api.SendMessageResult(context.Background(), 1, "hi")
	apiErr, ok := tgbot.AsAPIError(err)
	if !ok || apiErr.Code != 429 || apiErr.RetryAfter != 7*time.Second || apiErr.Permanent {
		t.Fatalf("expected temporary 429 with retry_after=7s, got %#v err=%v", apiErr, err)
	}
	if strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("error leaked token: %v", err)
	}

	id, err := api.SendMessageResult(context.Background(), 1, "hi")
	if err != nil || id != 55 {
		t.Fatalf("id=%d err=%v", id, err)
	}
}

func TestSendMessagePermanent403AndChatNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          false,
			"error_code":  403,
			"description": "Forbidden: bot was blocked by the user",
		})
	}))
	defer srv.Close()

	api := tgbot.NewAPI(srv.URL, "tok", 2*time.Second)
	_, err := api.SendMessageResult(context.Background(), 9, "x")
	if !tgbot.MarksUnreachableLink(err) {
		t.Fatalf("403 blocked should mark unreachable: %v", err)
	}
	apiErr, _ := tgbot.AsAPIError(err)
	if apiErr == nil || !apiErr.Permanent {
		t.Fatalf("expected permanent: %#v", apiErr)
	}
}

func TestSendMessage5xxTemporary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": false, "error_code": 502, "description": "Bad Gateway",
		})
	}))
	defer srv.Close()

	api := tgbot.NewAPI(srv.URL, "tok", 2*time.Second)
	_, err := api.SendMessageResult(context.Background(), 1, "x")
	temporary, _, _ := tgbot.ClassifySendError(err)
	if !temporary {
		t.Fatalf("5xx should be temporary: %v", err)
	}
}

func TestFormatPersonalIncidentMessageRussian(t *testing.T) {
	inc := domain.Incident{
		ID:                uuid.MustParse("11111111-1111-1111-1111-111111111111"),
		CreatedAt:         time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC),
		SrcIP:             netip.MustParseAddr("10.0.0.1"),
		DstIP:             netip.MustParseAddr("10.0.0.2"),
		AttackClass:       domain.AttackDDoS,
		Severity:          domain.SeverityCritical,
		Status:            domain.StatusOpen,
		MLConfidence:      0.87,
		RecommendedAction: "Ограничить источник",
	}
	text := tgbot.FormatPersonalIncidentMessage(inc)
	if !strings.Contains(text, "обнаружен инцидент") {
		t.Fatalf("missing russian header: %s", text)
	}
	if !strings.Contains(text, "DDoS") || !strings.Contains(text, "CRITICAL") {
		t.Fatalf("missing type/severity: %s", text)
	}
	if !strings.Contains(text, "Маршрут: 10.0.0.1 → 10.0.0.2") && !strings.Contains(text, "Источник: 10.0.0.1") {
		t.Fatalf("missing src/route: %s", text)
	}
	if !strings.Contains(text, "Уверенность модели в классе DDoS: 87%") {
		t.Fatalf("missing confidence: %s", text)
	}
	if !strings.Contains(text, "Рекомендация: Ограничить источник") {
		t.Fatalf("missing recommendation: %s", text)
	}
}
