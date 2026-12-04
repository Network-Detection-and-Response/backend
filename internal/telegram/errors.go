package telegram

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// APIError is a Telegram Bot API failure classified for personal delivery retry.
// Error() never includes the bot token or full HTTP URL.
type APIError struct {
	Code        int
	Description string
	RetryAfter  time.Duration
	HTTPStatus  int
	Permanent   bool
}

func (e *APIError) Error() string {
	if e == nil {
		return "telegram api error"
	}
	if e.Code != 0 {
		return fmt.Sprintf("telegram api error %d", e.Code)
	}
	if e.HTTPStatus != 0 {
		return fmt.Sprintf("telegram http %d", e.HTTPStatus)
	}
	return "telegram api error"
}

// IsTemporary reports whether the caller should retry with backoff.
func (e *APIError) IsTemporary() bool {
	return e != nil && !e.Permanent
}

// AsAPIError extracts *APIError from an error chain.
func AsAPIError(err error) (*APIError, bool) {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr, true
	}
	return nil, false
}

// ClassifySendError maps a transport or Telegram API error into retry vs permanent.
func ClassifySendError(err error) (temporary bool, retryAfter time.Duration, diagnostic string) {
	if err == nil {
		return false, 0, ""
	}
	if apiErr, ok := AsAPIError(err); ok {
		diag := sanitizeTelegramDescription(apiErr.Description)
		if diag == "" {
			diag = apiErr.Error()
		}
		return apiErr.IsTemporary(), apiErr.RetryAfter, diag
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true, 0, "temporary: request context done"
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "timeout"),
		strings.Contains(lower, "deadline exceeded"),
		strings.Contains(lower, "connection reset"),
		strings.Contains(lower, "temporary"),
		strings.Contains(lower, "i/o timeout"):
		return true, 0, "temporary network error"
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return true, 0, "temporary network error"
		}
	}
	return true, 0, "temporary send error"
}

func sanitizeTelegramDescription(desc string) string {
	desc = strings.TrimSpace(desc)
	if desc == "" {
		return ""
	}
	// Never persist long Telegram payloads; keep a short safe diagnostic.
	lower := strings.ToLower(desc)
	switch {
	case strings.Contains(lower, "bot was blocked"),
		strings.Contains(lower, "bot was blocked by the user"):
		return "bot blocked by user"
	case strings.Contains(lower, "chat not found"):
		return "chat not found"
	case strings.Contains(lower, "user is deactivated"):
		return "user deactivated"
	case strings.Contains(lower, "forbidden"):
		return "forbidden"
	case strings.Contains(lower, "too many requests"):
		return "too many requests"
	case strings.Contains(lower, "retry after"):
		return "rate limited"
	case strings.Contains(lower, "bad request"):
		return "bad request"
	}
	if len(desc) > 120 {
		desc = desc[:120]
	}
	// Strip anything that looks like a token fragment.
	if strings.Contains(desc, ":") && strings.Contains(desc, "bot") {
		return "telegram api rejected request"
	}
	return desc
}

func classifyAPIFailure(code, httpStatus int, description string, retryAfterSec int) *APIError {
	desc := sanitizeTelegramDescription(description)
	err := &APIError{
		Code:        code,
		Description: desc,
		HTTPStatus:  httpStatus,
	}
	if retryAfterSec > 0 {
		err.RetryAfter = time.Duration(retryAfterSec) * time.Second
	}

	switch {
	case code == 429 || httpStatus == 429:
		err.Permanent = false
		return err
	case code >= 500 || httpStatus >= 500:
		err.Permanent = false
		return err
	case code == 403 || httpStatus == 403:
		err.Permanent = true
		return err
	case isPermanentChatError(code, httpStatus, description):
		err.Permanent = true
		return err
	case code == 400 || httpStatus == 400:
		// Not every 400 is permanent — only chat/identity failures.
		if isPermanentChatError(code, httpStatus, description) {
			err.Permanent = true
		} else {
			// Unknown 400: treat as permanent to avoid infinite retry of bad payloads,
			// unless description clearly indicates a transient condition (none known).
			err.Permanent = true
		}
		return err
	default:
		if httpStatus >= 500 || code >= 500 {
			err.Permanent = false
		} else if code == 0 && httpStatus == 0 {
			err.Permanent = false
		} else {
			err.Permanent = false
		}
		return err
	}
}

func isPermanentChatError(code, httpStatus int, description string) bool {
	lower := strings.ToLower(description)
	if code == 403 || httpStatus == 403 {
		return true
	}
	permanentHints := []string{
		"bot was blocked",
		"bot was blocked by the user",
		"chat not found",
		"user is deactivated",
		"forbidden: bot was kicked",
		"have no rights to send a message",
		"peer_id_invalid",
		"chat_id is empty",
	}
	for _, h := range permanentHints {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

// MarksUnreachableLink reports whether a permanent API error should flag the Telegram link.
func MarksUnreachableLink(err error) bool {
	apiErr, ok := AsAPIError(err)
	if !ok || !apiErr.Permanent {
		return false
	}
	if apiErr.Code == 403 || apiErr.HTTPStatus == 403 {
		return true
	}
	return isPermanentChatError(apiErr.Code, apiErr.HTTPStatus, apiErr.Description)
}
