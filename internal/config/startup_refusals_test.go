package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// loadWith runs Load against a cleared environment plus the given variables.
func loadWith(t *testing.T, env map[string]string) (Config, error) {
	t.Helper()
	clearLoadEnv(t)
	for name, value := range env {
		t.Setenv(name, value)
	}
	return Load()
}

// requireRefusal fails unless err names variable and carries none of the
// forbidden strings (a raw value must never ride in a startup error).
func requireRefusal(t *testing.T, err error, variable string, forbidden ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s to be refused, Load succeeded", variable)
	}
	if !strings.Contains(err.Error(), variable) {
		t.Fatalf("expected the error to name %s, got %v", variable, err)
	}
	for _, value := range forbidden {
		if strings.Contains(err.Error(), value) {
			t.Fatalf("the %s error echoes the value it refused", variable)
		}
	}
}

func TestLoadRefusesAnExplicitZeroSweepDeleteCap(t *testing.T) {
	_, err := loadWith(t, map[string]string{"LAPSED_ACCOUNT_SWEEP_MAX_DELETES": "0"})
	requireRefusal(t, err, "LAPSED_ACCOUNT_SWEEP_MAX_DELETES")

	cfg, err := loadWith(t, map[string]string{"LAPSED_ACCOUNT_SWEEP_MAX_DELETES": ""})
	if err != nil || cfg.LapsedAccountSweepMaxDeletes != 0 {
		t.Fatalf("an unset cap must stay the unbounded default, got %d, %v", cfg.LapsedAccountSweepMaxDeletes, err)
	}
}

func TestLoadRefusesRateLimitWindowsPastTheCeiling(t *testing.T) {
	for _, name := range []string{"AUTH_RATE_LIMIT_WINDOW", "SYNC_RATE_LIMIT_WINDOW"} {
		_, err := loadWith(t, map[string]string{name: (MaxRateLimitWindow + time.Second).String()})
		requireRefusal(t, err, name)

		if _, err := loadWith(t, map[string]string{name: MaxRateLimitWindow.String()}); err != nil {
			t.Fatalf("%s at the ceiling must load: %v", name, err)
		}
	}
}

func TestLoadRefusesABlobCapPastTheCeiling(t *testing.T) {
	_, err := loadWith(t, map[string]string{"MAX_BLOB_BYTES": fmt.Sprint(MaxBlobBytesCeiling + 1)})
	requireRefusal(t, err, "MAX_BLOB_BYTES")

	cfg, err := loadWith(t, map[string]string{"MAX_BLOB_BYTES": fmt.Sprint(MaxBlobBytesCeiling)})
	if err != nil || cfg.MaxBlobBytes != MaxBlobBytesCeiling {
		t.Fatalf("a blob cap at the ceiling must load, got %d, %v", cfg.MaxBlobBytes, err)
	}
}

func TestLoadRefusesAnAllowedHostsValueThatListsNoHost(t *testing.T) {
	for _, value := range []string{",", " , ,", " "} {
		_, err := loadWith(t, map[string]string{"ALLOWED_HOSTS": value})
		requireRefusal(t, err, "ALLOWED_HOSTS")
	}
	cfg, err := loadWith(t, map[string]string{"ALLOWED_HOSTS": ""})
	if err != nil || cfg.AllowedHosts != nil {
		t.Fatalf("an unset ALLOWED_HOSTS stays the open default, got %v, %v", cfg.AllowedHosts, err)
	}
}

func TestParseAllowedHostEntryAcceptsAnOptionalCanonicalPort(t *testing.T) {
	good := map[string]string{
		"Sync.Example.com":      "sync.example.com",
		"sync.example.com:8443": "sync.example.com:8443",
		" sync.example.com. ":   "sync.example.com",
	}
	for in, want := range good {
		if got, err := ParseAllowedHostEntry(in); err != nil || got != want {
			t.Errorf("ParseAllowedHostEntry(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"sync.example.com:", "sync.example.com:0", "sync.example.com:08443", "sync.example.com:65536", "sync.example.com:+443", "sync.example.com:80:80", ":8443", "sync.example.com:http", "sync.example.com:443", "sync.example.com:80"} {
		if got, err := ParseAllowedHostEntry(in); err == nil {
			t.Errorf("ParseAllowedHostEntry(%q) = %q, want a refusal", in, got)
		}
	}
}

func TestLoadRefusesPlaceholderSecretsWithoutEchoingThem(t *testing.T) {
	// The repository's own example key (scripts and docs once carried it) and
	// the shapes a template leaves behind.
	exampleKey := strings.Repeat("0123456789abcdef", 4)
	for _, key := range []string{exampleKey, strings.Repeat("ab", 32), strings.Repeat("a1b2", 16), strings.Repeat("0", 64)} {
		_, err := loadWith(t, map[string]string{"FIELD_ENCRYPTION_KEY": key})
		requireRefusal(t, err, "FIELD_ENCRYPTION_KEY", key)
	}
	if _, err := loadWith(t, map[string]string{"FIELD_ENCRYPTION_KEY": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"}); err != nil {
		t.Fatalf("a non-repeating key must load: %v", err)
	}

	for _, token := range []string{strings.Repeat("a", 40), strings.Repeat("abcd", 10), "changeme-changeme-changeme-12345678", "Replace_Me-with-a-real-token-0123456789"} {
		_, err := loadWith(t, map[string]string{"MANAGED_BRIDGE_TOKEN": token})
		requireRefusal(t, err, "MANAGED_BRIDGE_TOKEN", token)

		_, err = loadWith(t, map[string]string{"METRICS_ENABLED": "true", "METRICS_BEARER_TOKEN": token})
		requireRefusal(t, err, "METRICS_BEARER_TOKEN", token)
	}
	if _, err := loadWith(t, map[string]string{"MANAGED_BRIDGE_TOKEN": bridgeTokenFixture}); err != nil {
		t.Fatalf("a high-entropy-shaped token must load: %v", err)
	}
}

func TestLoadParseErrorsNameTheVariableNotTheValue(t *testing.T) {
	const raw = "zq9-raw-value"
	for _, name := range []string{
		"REGISTRATION_ENABLED",             // bool
		"SESSION_TTL",                      // duration
		"HTTP_READ_TIMEOUT",                // positive duration
		"MAX_DEVICES",                      // positive int
		"LAPSED_ACCOUNT_SWEEP_LIMIT",       // non-negative int
		"LAPSED_ACCOUNT_SWEEP_MAX_DELETES", // explicit cap
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadWith(t, map[string]string{name: raw})
			requireRefusal(t, err, name, raw)
		})
	}
}
