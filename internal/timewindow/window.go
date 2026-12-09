package timewindow

import (
	"fmt"
	"strings"
	"time"
)

// Parse resolves a window token into duration. "all" → (0, true).
// Named tokens are preferred; Go's time.ParseDuration does not support "d".
// Empty raw uses fallback (or all if fallback <= 0).
func Parse(raw string, fallback time.Duration) (d time.Duration, all bool, err error) {
	token := strings.ToLower(strings.TrimSpace(raw))
	if token == "" {
		if fallback <= 0 {
			return 0, true, nil
		}
		return fallback, false, nil
	}
	if token == "all" {
		return 0, true, nil
	}
	switch token {
	case "15m":
		return 15 * time.Minute, false, nil
	case "1h":
		return time.Hour, false, nil
	case "6h":
		return 6 * time.Hour, false, nil
	case "24h":
		return 24 * time.Hour, false, nil
	case "7d":
		return 7 * 24 * time.Hour, false, nil
	default:
		d, err = time.ParseDuration(token)
		if err != nil {
			return 0, false, fmt.Errorf("unsupported window %q (use 15m|1h|6h|24h|7d|all)", raw)
		}
		if d <= 0 {
			return 0, false, fmt.Errorf("window must be positive")
		}
		return d, false, nil
	}
}
