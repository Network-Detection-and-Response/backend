package timewindow_test

import (
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/timewindow"
)

func TestParseNamedWindows(t *testing.T) {
	cases := []struct {
		raw  string
		want time.Duration
	}{
		{"15m", 15 * time.Minute},
		{"1h", time.Hour},
		{"6h", 6 * time.Hour},
		{"24h", 24 * time.Hour},
		{"7d", 7 * 24 * time.Hour},
		{"15M", 15 * time.Minute},
	}
	for _, tc := range cases {
		d, all, err := timewindow.Parse(tc.raw, 0)
		if err != nil {
			t.Fatalf("%s: %v", tc.raw, err)
		}
		if all {
			t.Fatalf("%s: unexpected all", tc.raw)
		}
		if d != tc.want {
			t.Fatalf("%s: got %v want %v", tc.raw, d, tc.want)
		}
	}
}

func TestParseAllAndEmpty(t *testing.T) {
	_, all, err := timewindow.Parse("all", 15*time.Minute)
	if err != nil || !all {
		t.Fatalf("all: err=%v all=%v", err, all)
	}

	d, all, err := timewindow.Parse("", 15*time.Minute)
	if err != nil || all || d != 15*time.Minute {
		t.Fatalf("empty+fallback: d=%v all=%v err=%v", d, all, err)
	}

	_, all, err = timewindow.Parse("", 0)
	if err != nil || !all {
		t.Fatalf("empty+zero fallback: err=%v all=%v", err, all)
	}
}

func TestParseInvalid(t *testing.T) {
	_, _, err := timewindow.Parse("nope", 15*time.Minute)
	if err == nil {
		t.Fatal("expected error")
	}
	_, _, err = timewindow.Parse("0s", 15*time.Minute)
	if err == nil {
		t.Fatal("expected positive window error")
	}
}
