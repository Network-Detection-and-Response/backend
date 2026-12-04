package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	maxAPIBodyBytes     = 1 << 20 // 1 MiB
	defaultHTTPTimeout  = 40 * time.Second
	maxSendTextRunes    = 4000
)

// API talks to Telegram Bot API. The bot token is never included in error strings or logs by this type.
type API struct {
	apiBase string
	token   string
	client  *http.Client
}

// NewAPI builds a Bot API client. Callers must not log the token.
func NewAPI(apiBase, token string, httpTimeout time.Duration) *API {
	apiBase = strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if apiBase == "" {
		apiBase = "https://api.telegram.org"
	}
	if httpTimeout <= 0 {
		httpTimeout = defaultHTTPTimeout
	}
	return &API{
		apiBase: apiBase,
		token:   token,
		client:  &http.Client{Timeout: httpTimeout},
	}
}

// GetUpdates performs long polling. timeoutSec is Telegram's long-poll wait (seconds).
func (a *API) GetUpdates(ctx context.Context, offset int64, timeoutSec int) ([]Update, error) {
	if timeoutSec < 0 {
		timeoutSec = 0
	}
	q := url.Values{}
	q.Set("offset", strconv.FormatInt(offset, 10))
	q.Set("timeout", strconv.Itoa(timeoutSec))
	q.Set("allowed_updates", `["message"]`)
	q.Set("limit", "100")

	var updates []Update
	err := a.get(ctx, "getUpdates", q, &updates)
	return updates, err
}

// SendMessage delivers text to an arbitrary chat. chatID comes from Telegram Update, never from user-typed IDs.
func (a *API) SendMessage(ctx context.Context, chatID int64, text string) error {
	text = strings.TrimSpace(text)
	if chatID == 0 || text == "" {
		return fmt.Errorf("telegram send: missing chat or text")
	}
	if runes := []rune(text); len(runes) > maxSendTextRunes {
		text = string(runes[:maxSendTextRunes])
	}
	body, err := json.Marshal(map[string]any{
		"chat_id": chatID,
		"text":    text,
	})
	if err != nil {
		return err
	}
	return a.postJSON(ctx, "sendMessage", body, nil)
}

func (a *API) get(ctx context.Context, method string, query url.Values, dest any) error {
	u := a.methodURL(method)
	if query != nil {
		u = u + "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	return a.do(req, dest)
}

func (a *API) postJSON(ctx context.Context, method string, body []byte, dest any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.methodURL(method), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return a.do(req, dest)
}

func (a *API) methodURL(method string) string {
	// Token stays in the path as required by Telegram; never copy this URL into logs/errors.
	return fmt.Sprintf("%s/bot%s/%s", a.apiBase, a.token, method)
}

func (a *API) do(req *http.Request, dest any) error {
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxAPIBodyBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return err
	}

	var envelope apiResponse
	if err := json.Unmarshal(raw, &envelope); err != nil {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("telegram http %d", resp.StatusCode)
		}
		return fmt.Errorf("telegram decode response")
	}
	if !envelope.OK {
		code := envelope.ErrorCode
		if code == 0 {
			code = resp.StatusCode
		}
		// Description may contain request hints but must never include our token (Telegram does not echo it).
		return fmt.Errorf("telegram api error %d", code)
	}
	if dest == nil || len(envelope.Result) == 0 || string(envelope.Result) == "null" {
		return nil
	}
	if err := json.Unmarshal(envelope.Result, dest); err != nil {
		return fmt.Errorf("telegram decode result")
	}
	return nil
}
