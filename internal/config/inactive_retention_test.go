package config

import (
	"strings"
	"testing"
	"time"
)

// TestInactiveAccountRetentionIsOffByDefault pins the shipped default: no
// self-hosted account is ever erased for inactivity unless the operator opts
// in.
func TestInactiveAccountRetentionIsOffByDefault(t *testing.T) {
	clearLoadEnv(t)
	t.Setenv("INACTIVE_ACCOUNT_RETENTION", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.InactiveAccountRetention != 0 {
		t.Fatalf("InactiveAccountRetention = %v, want 0 (off)", cfg.InactiveAccountRetention)
	}
}

func TestInactiveAccountRetentionAcceptsZeroAndTheFloor(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"0":     0,
		"720h":  MinInactiveAccountRetention,
		"8760h": 365 * 24 * time.Hour,
	} {
		clearLoadEnv(t)
		t.Setenv("INACTIVE_ACCOUNT_RETENTION", value)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load(%q): %v", value, err)
		}
		if cfg.InactiveAccountRetention != want {
			t.Fatalf("Load(%q) retention = %v, want %v", value, cfg.InactiveAccountRetention, want)
		}
	}
}

// TestInactiveAccountRetentionRefusesAShortOrNegativeWindow covers the typo
// the floor exists for ("90m" meant as 90 days) and a negative value, plus a
// value that is not a duration at all.
func TestInactiveAccountRetentionRefusesAShortOrNegativeWindow(t *testing.T) {
	for _, value := range []string{"90m", "719h59m", "-720h", "90d"} {
		clearLoadEnv(t)
		t.Setenv("INACTIVE_ACCOUNT_RETENTION", value)
		_, err := Load()
		if err == nil {
			t.Fatalf("Load accepted INACTIVE_ACCOUNT_RETENTION=%q", value)
		}
		if !strings.Contains(err.Error(), "INACTIVE_ACCOUNT_RETENTION") {
			t.Fatalf("Load(%q) error %q does not name the variable", value, err)
		}
	}
}
