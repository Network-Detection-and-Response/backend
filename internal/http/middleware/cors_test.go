package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestCORSPreflightAllowsPutAndDelete(t *testing.T) {
	gin.SetMode(gin.TestMode)
	allowed := "http://127.0.0.1:3000"

	r := gin.New()
	r.Use(CORS([]string{allowed}))
	r.PUT("/api/v1/telegram/notification-settings", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})
	r.DELETE("/api/v1/telegram/link", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(http.MethodOptions, "/api/v1/telegram/notification-settings", nil)
		if method == http.MethodDelete {
			req = httptest.NewRequest(http.MethodOptions, "/api/v1/telegram/link", nil)
		}
		req.Header.Set("Origin", allowed)
		req.Header.Set("Access-Control-Request-Method", method)
		req.Header.Set("Access-Control-Request-Headers", "Content-Type")

		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusNoContent {
			t.Fatalf("%s preflight: status=%d want=204", method, w.Code)
		}
		if got := w.Header().Get("Access-Control-Allow-Origin"); got != allowed {
			t.Fatalf("%s preflight: Allow-Origin=%q want=%q", method, got, allowed)
		}
		if got := w.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
			t.Fatalf("%s preflight: Allow-Credentials=%q want=true", method, got)
		}
		allowMethods := w.Header().Get("Access-Control-Allow-Methods")
		if !containsToken(allowMethods, method) {
			t.Fatalf("%s preflight: Allow-Methods=%q missing %s", method, allowMethods, method)
		}
	}
}

func TestCORSRejectsUnknownOrigin(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(CORS([]string{"http://127.0.0.1:3000"}))
	r.Any("/x", func(c *gin.Context) { c.Status(http.StatusOK) })

	req := httptest.NewRequest(http.MethodOptions, "/x", nil)
	req.Header.Set("Origin", "http://evil.example")
	req.Header.Set("Access-Control-Request-Method", http.MethodPut)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("status=%d want=204", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("unexpected Allow-Origin for unknown origin: %q", got)
	}
}

func containsToken(header, token string) bool {
	for _, part := range splitCSV(header) {
		if part == token {
			return true
		}
	}
	return false
}

func splitCSV(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			part := trimSpace(s[start:i])
			if part != "" {
				out = append(out, part)
			}
			start = i + 1
		}
	}
	return out
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}
