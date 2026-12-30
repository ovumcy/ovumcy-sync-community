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

// MAX_ACCOUNTS is opt-in: unset or 0 keeps registration unlimited, a positive
// value is the cap, and a negative or non-numeric one stops startup naming
// the variable.
func TestLoadReadsMaxAccounts(t *testing.T) {
	for _, unset := range []string{"", "0"} {
		cfg, err := loadWith(t, map[string]string{"MAX_ACCOUNTS": unset})
		if err != nil || cfg.MaxAccounts != 0 {
			t.Fatalf("MAX_ACCOUNTS=%q must stay unlimited, got %d, %v", unset, cfg.MaxAccounts, err)
		}
	}

	cfg, err := loadWith(t, map[string]string{"MAX_ACCOUNTS": "25"})
	if err != nil || cfg.MaxAccounts != 25 {
		t.Fatalf("MAX_ACCOUNTS=25 must load as 25, got %d, %v", cfg.MaxAccounts, err)
	}

	for _, bad := range []string{"-1", "many", "1.5"} {
		_, err := loadWith(t, map[string]string{"MAX_ACCOUNTS": bad})
		requireRefusal(t, err, "MAX_ACCOUNTS", bad)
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
		"192.168.1.5:8080":      "192.168.1.5:8080",
		"2001:DB8::5":           "[2001:db8::5]",
		" [2001:db8:0::5] ":     "[2001:db8::5]",
		"[2001:db8::5]:8080":    "[2001:db8::5]:8080",
	}
	for in, want := range good {
		if got, err := ParseAllowedHostEntry(in); err != nil || got != want {
			t.Errorf("ParseAllowedHostEntry(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"sync.example.com:", "sync.example.com:0", "sync.example.com:08443", "sync.example.com:65536", "sync.example.com:+443", "sync.example.com:80:80", ":8443", "sync.example.com:http", "sync.example.com:443", "sync.example.com:80",
		"[::1", "[]", "[::1]8080", "[::1]:", "[::1]:443", "[::1]:8080:1", "[192.168.1.5]", "[sync.example.com]", "fe80::1%eth0", "http://[::1]"} {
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

// publishedDevOverlayToken is the MANAGED_BRIDGE_TOKEN default in
// ovumcy-managed's public docker-compose.dev.yml (SYNC-33).
const publishedDevOverlayToken = "dev-only-bridge-token-not-a-secret-0000"

func TestLoadRefusesThePublishedDevOverlayBearerToken(t *testing.T) {
	if weakBearerToken(publishedDevOverlayToken) {
		t.Fatal("the overlay token now trips the shape check; this test no longer pins the digest refusal")
	}
	for _, token := range []string{publishedDevOverlayToken, " " + publishedDevOverlayToken + "\t"} {
		_, err := loadWith(t, map[string]string{"MANAGED_BRIDGE_TOKEN": token})
		requireRefusal(t, err, "MANAGED_BRIDGE_TOKEN", publishedDevOverlayToken)

		_, err = loadWith(t, map[string]string{"METRICS_ENABLED": "true", "METRICS_BEARER_TOKEN": token})
		requireRefusal(t, err, "METRICS_BEARER_TOKEN", publishedDevOverlayToken)
	}
}

func TestDevPlaceholderOptInAdmitsTheOverlayTokenAndWarns(t *testing.T) {
	cfg, err := loadWith(t, map[string]string{"MANAGED_BRIDGE_TOKEN": publishedDevOverlayToken, "ALLOW_DEV_PLACEHOLDER_SECRETS": "true"})
	if err != nil {
		t.Fatalf("the opt-in must admit the overlay token: %v", err)
	}
	warning := cfg.DevPlaceholderSecretsWarning()
	if !strings.Contains(warning, "MANAGED_BRIDGE_TOKEN") || strings.Contains(warning, publishedDevOverlayToken) {
		t.Fatalf("the warning must name the variable, not the value: %q", warning)
	}

	cfg, err = loadWith(t, map[string]string{"METRICS_ENABLED": "true", "METRICS_BEARER_TOKEN": publishedDevOverlayToken, "ALLOW_DEV_PLACEHOLDER_SECRETS": "true"})
	if err != nil {
		t.Fatalf("the opt-in must admit the overlay token as the metrics bearer: %v", err)
	}
	if warning := cfg.DevPlaceholderSecretsWarning(); !strings.Contains(warning, "METRICS_BEARER_TOKEN") || strings.Contains(warning, publishedDevOverlayToken) {
		t.Fatalf("the warning must name the metrics variable, not the value: %q", warning)
	}

	cfg, err = loadWith(t, map[string]string{"MANAGED_BRIDGE_TOKEN": bridgeTokenFixture, "ALLOW_DEV_PLACEHOLDER_SECRETS": "true"})
	if err != nil || !strings.Contains(cfg.DevPlaceholderSecretsWarning(), "unset it") {
		t.Fatalf("an idle opt-in must still warn, got %q, %v", cfg.DevPlaceholderSecretsWarning(), err)
	}

	cfg, err = loadWith(t, map[string]string{"MANAGED_BRIDGE_TOKEN": bridgeTokenFixture})
	if err != nil || cfg.DevPlaceholderSecretsWarning() != "" {
		t.Fatalf("no opt-in, no warning; got %q, %v", cfg.DevPlaceholderSecretsWarning(), err)
	}

	// The opt-in admits only the published value, never a weak shape.
	_, err = loadWith(t, map[string]string{"MANAGED_BRIDGE_TOKEN": strings.Repeat("a", 40), "ALLOW_DEV_PLACEHOLDER_SECRETS": "true"})
	requireRefusal(t, err, "MANAGED_BRIDGE_TOKEN")
}

func TestAlteredDevOverlayTokensAreRefusedEvenWithTheOptIn(t *testing.T) {
	// An env file that keeps the quotes, or a re-cased copy, misses the digest.
	for _, token := range []string{`"` + publishedDevOverlayToken + `"`, strings.ToUpper(publishedDevOverlayToken), "my-Not_A_Secret-bridge-token-4f9c2e81"} {
		for _, optIn := range []string{"", "true"} {
			_, err := loadWith(t, map[string]string{"MANAGED_BRIDGE_TOKEN": token, "ALLOW_DEV_PLACEHOLDER_SECRETS": optIn})
			requireRefusal(t, err, "MANAGED_BRIDGE_TOKEN", token)

			_, err = loadWith(t, map[string]string{"METRICS_ENABLED": "true", "METRICS_BEARER_TOKEN": token, "ALLOW_DEV_PLACEHOLDER_SECRETS": optIn})
			requireRefusal(t, err, "METRICS_BEARER_TOKEN", token)
		}
	}
}

func TestLoadParseErrorsNameTheVariableNotTheValue(t *testing.T) {
	const raw = "zq9-raw-value"
	for _, name := range []string{
		"REGISTRATION_ENABLED",             // bool
		"ALLOW_DEV_PLACEHOLDER_SECRETS",    // bool, gates a secret check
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
