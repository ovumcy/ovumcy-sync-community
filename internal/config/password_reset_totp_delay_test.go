package config

import (
	"strings"
	"testing"
	"time"
)

// PASSWORD_RESET_TOTP_DELAY defaults to 48h and is refused at startup below
// the one-day floor, above the ceiling, and at zero.
func TestPasswordResetTOTPDelayIsBounded(t *testing.T) {
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load with defaults: %v", err)
	}
	if cfg.PasswordResetTOTPDelay != 48*time.Hour {
		t.Fatalf("default = %s, want 48h", cfg.PasswordResetTOTPDelay)
	}

	t.Setenv("PASSWORD_RESET_TOTP_DELAY", "72h")
	if cfg, err := Load(); err != nil || cfg.PasswordResetTOTPDelay != 72*time.Hour {
		t.Fatalf("72h: %s, %v", cfg.PasswordResetTOTPDelay, err)
	}
	for _, value := range []string{"23h59m", "721h", "0", "-48h"} {
		t.Setenv("PASSWORD_RESET_TOTP_DELAY", value)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PASSWORD_RESET_TOTP_DELAY") {
			t.Fatalf("%s: expected a PASSWORD_RESET_TOTP_DELAY refusal, got %v", value, err)
		}
	}
}
