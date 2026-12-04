package telegram_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tgbot "github.com/Network-Detection-and-Response/backend/internal/telegram"
)

func TestAPIGetUpdatesAndSendMessage(t *testing.T) {
	var sawToken atomic.Bool
	var gotOffset string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "SECRETTOKEN") {
			sawToken.Store(true)
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			gotOffset = r.URL.Query().Get("offset")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"result": []map[string]any{
					{
						"update_id": 42,
						"message": map[string]any{
							"message_id": 1,
							"from":       map[string]any{"id": 7, "is_bot": false},
							"chat":       map[string]any{"id": 9, "type": "private"},
							"text":       "/help",
						},
					},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 2}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	api := tgbot.NewAPI(srv.URL, "SECRETTOKEN", 2*time.Second)
	updates, err := api.GetUpdates(context.Background(), 10, 1)
	if err != nil {
		t.Fatal(err)
	}
	if gotOffset != "10" || len(updates) != 1 || updates[0].UpdateID != 42 {
		t.Fatalf("offset=%q updates=%+v", gotOffset, updates)
	}
	if err := api.SendMessage(context.Background(), 9, "hi"); err != nil {
		t.Fatal(err)
	}
	if !sawToken.Load() {
		t.Fatal("expected token in telegram path (not logged)")
	}
}

func TestAPITimeoutAndTemporaryError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/getUpdates") {
			time.Sleep(200 * time.Millisecond)
			return
		}
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"ok":false,"error_code":502,"description":"Bad Gateway"}`))
	}))
	defer srv.Close()

	api := tgbot.NewAPI(srv.URL, "tok", 50*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, err := api.GetUpdates(ctx, 0, 1)
	if err == nil {
		t.Fatal("expected timeout/cancel error")
	}

	api2 := tgbot.NewAPI(srv.URL, "tok", 2*time.Second)
	err = api2.SendMessage(context.Background(), 1, "x")
	if err == nil || !strings.Contains(err.Error(), "telegram api error") {
		t.Fatalf("expected api error, got %v", err)
	}
	if strings.Contains(err.Error(), "tok") || strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("error must not leak token/url: %v", err)
	}
}

func TestPollerOffsetAndGracefulShutdown(t *testing.T) {
	var calls atomic.Int32
	var lastOffset atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/getUpdates") {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{}})
			return
		}
		n := calls.Add(1)
		if off := r.URL.Query().Get("offset"); off != "" {
			if v, err := strconv.ParseInt(off, 10, 64); err == nil {
				lastOffset.Store(v)
			}
		}
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"result": []map[string]any{
					{"update_id": 5, "message": map[string]any{
						"message_id": 1,
						"from":       map[string]any{"id": 1, "is_bot": false},
						"chat":       map[string]any{"id": 2, "type": "private"},
						"text":       "/help",
					}},
					{"update_id": 6, "message": map[string]any{
						"message_id": 2,
						"from":       map[string]any{"id": 1, "is_bot": false},
						"chat":       map[string]any{"id": 2, "type": "private"},
						"text":       "/help",
					}},
				},
			})
			return
		}
		// Subsequent polls should use offset 7 (max update_id + 1)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": []any{}})
	}))
	defer srv.Close()

	api := tgbot.NewAPI(srv.URL, "tok", 2*time.Second)
	out := &memOutbox{}
	h := &tgbot.Handler{Out: out, BotUser: "bot"} // /help only — Linker unused
	p := tgbot.NewPoller(api, h, nil, tgbot.PollerConfig{
		LongPollWait:  time.Second,
		RetryBase:     10 * time.Millisecond,
		MaxRetrySleep: 50 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	p.Start(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if calls.Load() >= 2 && lastOffset.Load() == 7 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if lastOffset.Load() != 7 {
		t.Fatalf("expected offset 7 after processing update_id 6, got %d calls=%d", lastOffset.Load(), calls.Load())
	}

	cancel()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), time.Second)
	defer shutCancel()
	p.Shutdown(shutCtx)

	// Double start must be ignored
	p.Start(context.Background())
}
