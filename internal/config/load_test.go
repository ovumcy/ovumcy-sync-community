package config

import (
	"strings"
	"testing"
	"time"
)

// loadEnvVars lists every environment variable Load reads. Tests use it to
// reset the environment to a clean slate before applying only the overrides
// a given case cares about, so leftover state from an earlier subtest (or
// the developer's own shell) can never leak into Load's defaults.
var loadEnvVars = []string{
	"BIND_ADDR",
	"DB_PATH",
	"SESSION_TTL",
	"SESSION_IDLE_TTL",
	"MAX_DEVICES",
	"MAX_BLOB_BYTES",
	"AUTH_RATE_LIMIT_COUNT",
	"AUTH_RATE_LIMIT_WINDOW",
	"MAX_SESSIONS_PER_ACCOUNT",
	"SYNC_RATE_LIMIT_COUNT",
	"SYNC_RATE_LIMIT_WINDOW",
	"MANAGED_BRIDGE_TOKEN",
	"METRICS_ENABLED",
	"LOG_CLIENT_IP",
	"METRICS_BEARER_TOKEN",
	"ALLOWED_ORIGINS",
	"ALLOWED_HOSTS",
	"TRUSTED_PROXY_CIDRS",
	"FIELD_ENCRYPTION_KEY",
	"FIELD_ENCRYPTION_KEY_PREVIOUS",
	"TOTP_ISSUER",
	"LAPSED_ACCOUNT_GRACE_PERIOD",
	"REGISTRATION_ENABLED",
	"MAX_ACCOUNTS",
	"ALLOW_DEV_PLACEHOLDER_SECRETS",
	"MANAGED_BRIDGE_TOKEN_FILE",
	"METRICS_BEARER_TOKEN_FILE",
	"FIELD_ENCRYPTION_KEY_FILE",
	"FIELD_ENCRYPTION_KEY_PREVIOUS_FILE",
	"TLS_CERT_FILE",
	"TLS_KEY_FILE",
	"TLS_CLIENT_CA_FILE",
	"TLS_TERMINATED_UPSTREAM",
	"HSTS_MAX_AGE",
}

// bridgeTokenFixture is exactly MinManagedBridgeTokenBytes long.
const bridgeTokenFixture = "bridge-token-fixture-32-bytes-ok"

// metricsTokenFixture is exactly MinMetricsBearerTokenBytes long.
const metricsTokenFixture = "metrics-token-fixture-32-bytesok"

// clearLoadEnv resets every Load-relevant environment variable to empty via
// t.Setenv, so Load observes only the overrides a test explicitly sets
// afterward. t.Setenv restores the prior value on test cleanup, so this is
// safe to call from every subtest without cross-test leakage.
func clearLoadEnv(t *testing.T) {
	t.Helper()
	for _, name := range loadEnvVars {
		t.Setenv(name, "")
	}
}

func TestLoadReturnsDefaultsWhenEnvironmentIsEmpty(t *testing.T) {
	clearLoadEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}

	want := Config{
		BindAddr:                 ":8080",
		DBPath:                   "./data/ovumcy-sync-community.sqlite",
		SessionTTL:               720 * time.Hour,
		MaxDevices:               5,
		MaxBlobBytes:             16 << 20,
		AuthRateLimitCount:       5,
		AuthRateLimitWindow:      15 * time.Minute,
		SyncRateLimitCount:       10,
		SyncRateLimitWindow:      time.Minute,
		ManagedBridgeToken:       "",
		MetricsEnabled:           false,
		LogClientIP:              false,
		MetricsBearerToken:       "",
		AllowedOrigins:           nil,
		TrustedProxyCIDRs:        nil,
		FieldEncryptionKey:       nil,
		TOTPIssuer:               "ovumcy-sync-community",
		LapsedAccountGracePeriod: 60 * 24 * time.Hour,
	}

	if cfg.BindAddr != want.BindAddr {
		t.Errorf("BindAddr = %q, want %q", cfg.BindAddr, want.BindAddr)
	}
	if cfg.DBPath != want.DBPath {
		t.Errorf("DBPath = %q, want %q", cfg.DBPath, want.DBPath)
	}
	if cfg.SessionTTL != want.SessionTTL {
		t.Errorf("SessionTTL = %s, want %s", cfg.SessionTTL, want.SessionTTL)
	}
	if cfg.MaxDevices != want.MaxDevices {
		t.Errorf("MaxDevices = %d, want %d", cfg.MaxDevices, want.MaxDevices)
	}
	if cfg.MaxBlobBytes != want.MaxBlobBytes {
		t.Errorf("MaxBlobBytes = %d, want %d", cfg.MaxBlobBytes, want.MaxBlobBytes)
	}
	if cfg.AuthRateLimitCount != want.AuthRateLimitCount {
		t.Errorf("AuthRateLimitCount = %d, want %d", cfg.AuthRateLimitCount, want.AuthRateLimitCount)
	}
	if cfg.AuthRateLimitWindow != want.AuthRateLimitWindow {
		t.Errorf("AuthRateLimitWindow = %s, want %s", cfg.AuthRateLimitWindow, want.AuthRateLimitWindow)
	}
	if cfg.MaxSessionsPerAccount != 10 {
		t.Errorf("MaxSessionsPerAccount = %d, want 10", cfg.MaxSessionsPerAccount)
	}
	if cfg.SyncRateLimitCount != want.SyncRateLimitCount {
		t.Errorf("SyncRateLimitCount = %d, want %d", cfg.SyncRateLimitCount, want.SyncRateLimitCount)
	}
	if cfg.SyncRateLimitWindow != want.SyncRateLimitWindow {
		t.Errorf("SyncRateLimitWindow = %s, want %s", cfg.SyncRateLimitWindow, want.SyncRateLimitWindow)
	}
	if cfg.ManagedBridgeToken != want.ManagedBridgeToken {
		t.Errorf("ManagedBridgeToken = %q, want %q", cfg.ManagedBridgeToken, want.ManagedBridgeToken)
	}
	if cfg.LogClientIP != want.LogClientIP {
		t.Errorf("LogClientIP = %t, want %t", cfg.LogClientIP, want.LogClientIP)
	}
	if cfg.MetricsEnabled != want.MetricsEnabled {
		t.Errorf("MetricsEnabled = %t, want %t", cfg.MetricsEnabled, want.MetricsEnabled)
	}
	if cfg.MetricsBearerToken != want.MetricsBearerToken {
		t.Errorf("MetricsBearerToken = %q, want %q", cfg.MetricsBearerToken, want.MetricsBearerToken)
	}
	if cfg.AllowedOrigins != nil {
		t.Errorf("AllowedOrigins = %#v, want nil", cfg.AllowedOrigins)
	}
	if cfg.TrustedProxyCIDRs != nil {
		t.Errorf("TrustedProxyCIDRs = %#v, want nil", cfg.TrustedProxyCIDRs)
	}
	if cfg.FieldEncryptionKey != nil {
		t.Errorf("FieldEncryptionKey = %#v, want nil", cfg.FieldEncryptionKey)
	}
	if cfg.TOTPIssuer != want.TOTPIssuer {
		t.Errorf("TOTPIssuer = %q, want %q", cfg.TOTPIssuer, want.TOTPIssuer)
	}
	if cfg.LapsedAccountGracePeriod != want.LapsedAccountGracePeriod {
		t.Errorf("LapsedAccountGracePeriod = %s, want %s", cfg.LapsedAccountGracePeriod, want.LapsedAccountGracePeriod)
	}
	if !cfg.RegistrationEnabled {
		t.Error("RegistrationEnabled = false, want true by default")
	}
}

// An operator who raised MAX_DEVICES past the fixed default must still start
// without setting MAX_SESSIONS_PER_ACCOUNT.
func TestLoadDerivesTheSessionCapFromMaxDevices(t *testing.T) {
	clearLoadEnv(t)
	t.Setenv("MAX_DEVICES", "12")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}
	if cfg.MaxSessionsPerAccount != 24 {
		t.Errorf("MaxSessionsPerAccount = %d, want 24", cfg.MaxSessionsPerAccount)
	}
}

// TestLoadSessionCapFloorsAtTenWhenTwiceMaxDevicesIsLower picks MAX_DEVICES
// values where the floor of 10 and twice MAX_DEVICES differ (at 5 they
// coincide, so the default alone cannot tell them apart): 2 and 3 take the
// floor, 6 takes the doubled value, and an explicit cap equal to MAX_DEVICES
// is accepted while one below it is refused.
func TestLoadSessionCapFloorsAtTenWhenTwiceMaxDevicesIsLower(t *testing.T) {
	for maxDevices, want := range map[string]int{"2": 10, "3": 10, "5": 10, "6": 12} {
		clearLoadEnv(t)
		t.Setenv("MAX_DEVICES", maxDevices)

		cfg, err := Load()
		if err != nil {
			t.Fatalf("MAX_DEVICES=%s: Load() returned error: %v", maxDevices, err)
		}
		if cfg.MaxSessionsPerAccount != want {
			t.Errorf("MAX_DEVICES=%s: MaxSessionsPerAccount = %d, want %d", maxDevices, cfg.MaxSessionsPerAccount, want)
		}
	}

	clearLoadEnv(t)
	t.Setenv("MAX_DEVICES", "12")
	t.Setenv("MAX_SESSIONS_PER_ACCOUNT", "12")
	if cfg, err := Load(); err != nil || cfg.MaxSessionsPerAccount != 12 {
		t.Fatalf("a cap equal to MAX_DEVICES must load, got %+v err=%v", cfg.MaxSessionsPerAccount, err)
	}
	t.Setenv("MAX_SESSIONS_PER_ACCOUNT", "11")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "MAX_SESSIONS_PER_ACCOUNT must be at least MAX_DEVICES") {
		t.Fatalf("a cap below MAX_DEVICES must be refused, got %v", err)
	}
}

func TestLoadAppliesEveryEnvOverride(t *testing.T) {
	clearLoadEnv(t)

	// A hex string decoding to exactly 32 bytes (the minimum accepted
	// length): 64 repeated hex digits, obviously-fake and patterned rather
	// than a realistic-looking secret.
	// Not a repeating pattern: Validate refuses those as placeholder keys.
	fakeHexKey := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

	t.Setenv("BIND_ADDR", "0.0.0.0:9090")
	t.Setenv("DB_PATH", "/data/custom.sqlite")
	t.Setenv("SESSION_TTL", "48h")
	t.Setenv("MAX_DEVICES", "3")
	t.Setenv("MAX_BLOB_BYTES", "1048576")
	t.Setenv("AUTH_RATE_LIMIT_COUNT", "20")
	t.Setenv("AUTH_RATE_LIMIT_WINDOW", "30s")
	t.Setenv("MAX_SESSIONS_PER_ACCOUNT", "7")
	t.Setenv("SYNC_RATE_LIMIT_COUNT", "40")
	t.Setenv("SYNC_RATE_LIMIT_WINDOW", "2m")
	t.Setenv("MANAGED_BRIDGE_TOKEN", bridgeTokenFixture)
	t.Setenv("METRICS_ENABLED", "true")
	t.Setenv("LOG_CLIENT_IP", "true")
	t.Setenv("METRICS_BEARER_TOKEN", metricsTokenFixture)
	t.Setenv("ALLOWED_ORIGINS", "https://a.example,https://b.example")
	t.Setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/24,127.0.0.1")
	t.Setenv("FIELD_ENCRYPTION_KEY", fakeHexKey)
	t.Setenv("TOTP_ISSUER", "custom-issuer")
	t.Setenv("LAPSED_ACCOUNT_GRACE_PERIOD", "720h")
	t.Setenv("REGISTRATION_ENABLED", "false")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}

	if cfg.BindAddr != "0.0.0.0:9090" {
		t.Errorf("BindAddr = %q, want %q", cfg.BindAddr, "0.0.0.0:9090")
	}
	if cfg.DBPath != "/data/custom.sqlite" {
		t.Errorf("DBPath = %q, want %q", cfg.DBPath, "/data/custom.sqlite")
	}
	if cfg.SessionTTL != 48*time.Hour {
		t.Errorf("SessionTTL = %s, want %s", cfg.SessionTTL, 48*time.Hour)
	}
	if cfg.MaxDevices != 3 {
		t.Errorf("MaxDevices = %d, want 3", cfg.MaxDevices)
	}
	if cfg.MaxSessionsPerAccount != 7 {
		t.Errorf("MaxSessionsPerAccount = %d, want 7", cfg.MaxSessionsPerAccount)
	}
	if cfg.MaxBlobBytes != 1048576 {
		t.Errorf("MaxBlobBytes = %d, want 1048576", cfg.MaxBlobBytes)
	}
	if cfg.AuthRateLimitCount != 20 {
		t.Errorf("AuthRateLimitCount = %d, want 20", cfg.AuthRateLimitCount)
	}
	if cfg.AuthRateLimitWindow != 30*time.Second {
		t.Errorf("AuthRateLimitWindow = %s, want %s", cfg.AuthRateLimitWindow, 30*time.Second)
	}
	if cfg.SyncRateLimitCount != 40 || cfg.SyncRateLimitWindow != 2*time.Minute {
		t.Errorf("SyncRateLimit = %d per %s, want 40 per 2m", cfg.SyncRateLimitCount, cfg.SyncRateLimitWindow)
	}
	if cfg.ManagedBridgeToken != bridgeTokenFixture {
		t.Errorf("ManagedBridgeToken = %q, want %q", cfg.ManagedBridgeToken, bridgeTokenFixture)
	}
	if !cfg.MetricsEnabled {
		t.Error("MetricsEnabled = false, want true")
	}
	if !cfg.LogClientIP {
		t.Error("LogClientIP = false, want true")
	}
	if cfg.MetricsBearerToken != metricsTokenFixture {
		t.Errorf("MetricsBearerToken = %q, want %q", cfg.MetricsBearerToken, metricsTokenFixture)
	}
	if len(cfg.AllowedOrigins) != 2 || cfg.AllowedOrigins[0] != "https://a.example" || cfg.AllowedOrigins[1] != "https://b.example" {
		t.Errorf("AllowedOrigins = %#v, want [https://a.example https://b.example]", cfg.AllowedOrigins)
	}
	if len(cfg.TrustedProxyCIDRs) != 2 || cfg.TrustedProxyCIDRs[0] != "10.0.0.0/24" || cfg.TrustedProxyCIDRs[1] != "127.0.0.1" {
		t.Errorf("TrustedProxyCIDRs = %#v, want [10.0.0.0/24 127.0.0.1]", cfg.TrustedProxyCIDRs)
	}
	if len(cfg.FieldEncryptionKey) != 32 {
		t.Errorf("len(FieldEncryptionKey) = %d, want 32", len(cfg.FieldEncryptionKey))
	}
	if cfg.TOTPIssuer != "custom-issuer" {
		t.Errorf("TOTPIssuer = %q, want %q", cfg.TOTPIssuer, "custom-issuer")
	}
	if cfg.LapsedAccountGracePeriod != 720*time.Hour {
		t.Errorf("LapsedAccountGracePeriod = %s, want %s", cfg.LapsedAccountGracePeriod, 720*time.Hour)
	}
	if cfg.RegistrationEnabled {
		t.Error("RegistrationEnabled = true, want false")
	}
}

// TestLoadSurfacesEveryValidationAndParseError exercises every error return
// path reachable through Load: each of the parse-then-validate helpers it
// calls in sequence, plus the Validate() call at the end. One misconfigured
// variable per case, everything else left at its valid default.
func TestLoadSurfacesEveryValidationAndParseError(t *testing.T) {
	tests := []struct {
		name    string
		envName string
		envValu string
		wantErr string
	}{
		{
			name:    "malformed session ttl duration",
			envName: "SESSION_TTL",
			envValu: "not-a-duration",
			wantErr: "SESSION_TTL",
		},
		{
			name:    "malformed session idle ttl duration",
			envName: "SESSION_IDLE_TTL",
			envValu: "two-weeks",
			wantErr: "SESSION_IDLE_TTL",
		},
		{
			name:    "negative session idle ttl",
			envName: "SESSION_IDLE_TTL",
			envValu: "-1h",
			wantErr: "SESSION_IDLE_TTL must not be negative",
		},
		{
			name:    "session idle ttl under a minute",
			envName: "SESSION_IDLE_TTL",
			envValu: "30s",
			wantErr: "SESSION_IDLE_TTL must be 0 or at least 1m",
		},
		{
			name:    "session idle ttl past session ttl",
			envName: "SESSION_IDLE_TTL",
			envValu: "721h",
			wantErr: "SESSION_IDLE_TTL must not exceed SESSION_TTL",
		},
		{
			// A typo must stop startup, never fall back to open registration.
			name:    "malformed registration enabled bool",
			envName: "REGISTRATION_ENABLED",
			envValu: "flase",
			wantErr: "REGISTRATION_ENABLED",
		},
		{
			name:    "malformed max devices int",
			envName: "MAX_DEVICES",
			envValu: "not-an-int",
			wantErr: "MAX_DEVICES",
		},
		{
			name:    "non-positive max devices int",
			envName: "MAX_DEVICES",
			envValu: "0",
			wantErr: "MAX_DEVICES",
		},
		{
			name:    "malformed max sessions per account int",
			envName: "MAX_SESSIONS_PER_ACCOUNT",
			envValu: "not-an-int",
			wantErr: "MAX_SESSIONS_PER_ACCOUNT",
		},
		{
			name:    "max sessions per account below max devices",
			envName: "MAX_SESSIONS_PER_ACCOUNT",
			envValu: "4",
			wantErr: "MAX_SESSIONS_PER_ACCOUNT",
		},
		{
			name:    "malformed max blob bytes int",
			envName: "MAX_BLOB_BYTES",
			envValu: "not-an-int",
			wantErr: "MAX_BLOB_BYTES",
		},
		{
			name:    "non-positive max blob bytes int",
			envName: "MAX_BLOB_BYTES",
			envValu: "-1",
			wantErr: "MAX_BLOB_BYTES",
		},
		{
			name:    "malformed auth rate limit count int",
			envName: "AUTH_RATE_LIMIT_COUNT",
			envValu: "not-an-int",
			wantErr: "AUTH_RATE_LIMIT_COUNT",
		},
		{
			name:    "malformed auth rate limit window duration",
			envName: "AUTH_RATE_LIMIT_WINDOW",
			envValu: "not-a-duration",
			wantErr: "AUTH_RATE_LIMIT_WINDOW",
		},
		{
			name:    "malformed sync rate limit count int",
			envName: "SYNC_RATE_LIMIT_COUNT",
			envValu: "not-an-int",
			wantErr: "SYNC_RATE_LIMIT_COUNT",
		},
		{
			name:    "malformed sync rate limit window duration",
			envName: "SYNC_RATE_LIMIT_WINDOW",
			envValu: "not-a-duration",
			wantErr: "SYNC_RATE_LIMIT_WINDOW",
		},
		{
			name:    "malformed metrics enabled bool",
			envName: "METRICS_ENABLED",
			envValu: "not-a-bool",
			wantErr: "METRICS_ENABLED",
		},
		{
			name:    "malformed log client ip bool",
			envName: "LOG_CLIENT_IP",
			envValu: "not-a-bool",
			wantErr: "LOG_CLIENT_IP",
		},
		{
			name:    "field encryption key too short",
			envName: "FIELD_ENCRYPTION_KEY",
			envValu: strings.Repeat("ab", 16), // decodes to 16 bytes, below the 32-byte floor
			wantErr: "FIELD_ENCRYPTION_KEY",
		},
		{
			name:    "field encryption key malformed hex",
			envName: "FIELD_ENCRYPTION_KEY",
			envValu: "not-hex-at-all-zz",
			wantErr: "FIELD_ENCRYPTION_KEY",
		},
		{
			name:    "managed bridge token below the floor fails validation",
			envName: "MANAGED_BRIDGE_TOKEN",
			envValu: strings.Repeat("b", MinManagedBridgeTokenBytes-1),
			wantErr: "MANAGED_BRIDGE_TOKEN must be at least 32 bytes (got 31)",
		},
		{
			name:    "managed bridge token padded to the floor with whitespace fails validation",
			envName: "MANAGED_BRIDGE_TOKEN",
			envValu: "  " + strings.Repeat("b", MinManagedBridgeTokenBytes-2),
			wantErr: "MANAGED_BRIDGE_TOKEN",
		},
		{
			name:    "empty bind addr fails validation",
			envName: "BIND_ADDR",
			envValu: " ",
			wantErr: "BIND_ADDR",
		},
		{
			name:    "empty db path fails validation",
			envName: "DB_PATH",
			envValu: " ",
			wantErr: "DB_PATH",
		},
		{
			name:    "invalid trusted proxy cidr fails validation",
			envName: "TRUSTED_PROXY_CIDRS",
			envValu: "not-a-cidr",
			wantErr: "TRUSTED_PROXY_CIDRS",
		},
		{
			name:    "metrics bearer token without metrics enabled fails validation",
			envName: "METRICS_BEARER_TOKEN",
			envValu: metricsTokenFixture,
			wantErr: "METRICS_BEARER_TOKEN",
		},
		{
			name:    "malformed lapsed account grace period duration",
			envName: "LAPSED_ACCOUNT_GRACE_PERIOD",
			envValu: "not-a-duration",
			wantErr: "LAPSED_ACCOUNT_GRACE_PERIOD",
		},
		{
			name:    "non-positive lapsed account grace period fails validation",
			envName: "LAPSED_ACCOUNT_GRACE_PERIOD",
			envValu: "0h",
			wantErr: "LAPSED_ACCOUNT_GRACE_PERIOD",
		},
		{
			name:    "lapsed account grace period typed as minutes fails validation",
			envName: "LAPSED_ACCOUNT_GRACE_PERIOD",
			envValu: "60m",
			wantErr: "LAPSED_ACCOUNT_GRACE_PERIOD must be at least 24h0m0s",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clearLoadEnv(t)
			t.Setenv(test.envName, test.envValu)

			_, err := Load()
			if err == nil {
				t.Fatalf("Load() succeeded, want error containing %q", test.wantErr)
			}
			if !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("Load() error = %q, want it to contain %q", err.Error(), test.wantErr)
			}
		})
	}
}

func TestFieldEncryptionKeyFromEnvAcceptsMinimumLength(t *testing.T) {
	t.Setenv("FIELD_ENCRYPTION_KEY", strings.Repeat("ab", 32)) // exactly 64 hex chars -> 32 bytes

	key, err := fieldEncryptionKeyFromEnv("FIELD_ENCRYPTION_KEY")
	if err != nil {
		t.Fatalf("fieldEncryptionKeyFromEnv() returned error: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("len(key) = %d, want 32", len(key))
	}
}

func TestFieldEncryptionKeyFromEnvAcceptsLongerKey(t *testing.T) {
	t.Setenv("FIELD_ENCRYPTION_KEY", strings.Repeat("cd", 48)) // 96 hex chars -> 48 bytes

	key, err := fieldEncryptionKeyFromEnv("FIELD_ENCRYPTION_KEY")
	if err != nil {
		t.Fatalf("fieldEncryptionKeyFromEnv() returned error: %v", err)
	}
	if len(key) != 48 {
		t.Fatalf("len(key) = %d, want 48", len(key))
	}
}

func TestFieldEncryptionKeyFromEnvTrimsWhitespace(t *testing.T) {
	t.Setenv("FIELD_ENCRYPTION_KEY", "  "+strings.Repeat("ab", 32)+"\t\n")

	key, err := fieldEncryptionKeyFromEnv("FIELD_ENCRYPTION_KEY")
	if err != nil {
		t.Fatalf("fieldEncryptionKeyFromEnv() returned error: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("len(key) = %d, want 32", len(key))
	}
}

func TestFieldEncryptionKeyFromEnvReturnsNilWhenAbsent(t *testing.T) {
	t.Setenv("FIELD_ENCRYPTION_KEY", "")

	key, err := fieldEncryptionKeyFromEnv("FIELD_ENCRYPTION_KEY")
	if err != nil {
		t.Fatalf("fieldEncryptionKeyFromEnv() returned error: %v", err)
	}
	if key != nil {
		t.Fatalf("key = %#v, want nil", key)
	}
}

func TestFieldEncryptionKeyFromEnvReturnsNilWhenWhitespaceOnly(t *testing.T) {
	t.Setenv("FIELD_ENCRYPTION_KEY", "   \t  ")

	key, err := fieldEncryptionKeyFromEnv("FIELD_ENCRYPTION_KEY")
	if err != nil {
		t.Fatalf("fieldEncryptionKeyFromEnv() returned error: %v", err)
	}
	if key != nil {
		t.Fatalf("key = %#v, want nil", key)
	}
}

func TestFieldEncryptionKeyFromEnvRejectsTooShortKey(t *testing.T) {
	// Valid hex (even length, valid digits) but decodes to only 16 bytes,
	// below the 32-byte floor documented in SECURITY.md.
	t.Setenv("FIELD_ENCRYPTION_KEY", strings.Repeat("ab", 16))

	_, err := fieldEncryptionKeyFromEnv("FIELD_ENCRYPTION_KEY")
	if err == nil {
		t.Fatal("expected error for a too-short key, got nil")
	}
	if !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Fatalf("error = %q, want it to mention the 32-byte floor", err.Error())
	}
	if !strings.Contains(err.Error(), "got 16") {
		t.Fatalf("error = %q, want it to report the decoded length", err.Error())
	}
}

func TestFieldEncryptionKeyFromEnvRejectsOddLengthHex(t *testing.T) {
	// Odd-length string can never be valid hex (each byte needs two digits).
	t.Setenv("FIELD_ENCRYPTION_KEY", strings.Repeat("a", 63))

	_, err := fieldEncryptionKeyFromEnv("FIELD_ENCRYPTION_KEY")
	if err == nil {
		t.Fatal("expected error for an odd-length hex string, got nil")
	}
	if !strings.Contains(err.Error(), "must be a hex-encoded byte string") {
		t.Fatalf("error = %q, want it to explain the hex-encoding requirement", err.Error())
	}
}

func TestFieldEncryptionKeyFromEnvRejectsInvalidHexCharacters(t *testing.T) {
	// Even length, but "z" is never a valid hex digit.
	t.Setenv("FIELD_ENCRYPTION_KEY", strings.Repeat("zz", 32))

	_, err := fieldEncryptionKeyFromEnv("FIELD_ENCRYPTION_KEY")
	if err == nil {
		t.Fatal("expected error for invalid hex characters, got nil")
	}
	if !strings.Contains(err.Error(), "must be a hex-encoded byte string") {
		t.Fatalf("error = %q, want it to explain the hex-encoding requirement", err.Error())
	}
	// The startup log must not carry any character of the key.
	if strings.ContainsAny(err.Error(), "zZ") {
		t.Fatalf("error = %q quotes key material", err.Error())
	}
}

func TestLoadRejectsMetricsWithoutBearerToken(t *testing.T) {
	t.Setenv("METRICS_ENABLED", "true")
	t.Setenv("METRICS_BEARER_TOKEN", "  ")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "METRICS_ENABLED=true requires METRICS_BEARER_TOKEN") {
		t.Fatalf("expected Load to refuse an unauthenticated /metrics, got %v", err)
	}
}

// TestLoadSessionIdleTTL pins SESSION_IDLE_TTL: two weeks by default, never
// past a shortened SESSION_TTL by default (a deployment that only lowered
// SESSION_TTL keeps starting), an explicit value as given, and 0 as the
// documented switch that disables the idle bound.
func TestLoadSessionIdleTTL(t *testing.T) {
	tests := []struct {
		name       string
		sessionTTL string
		idleTTL    string
		want       time.Duration
	}{
		{name: "default", want: 336 * time.Hour},
		{name: "default capped by a shorter session ttl", sessionTTL: "48h", want: 48 * time.Hour},
		{name: "explicit", idleTTL: "24h", want: 24 * time.Hour},
		{name: "equal to session ttl", sessionTTL: "72h", idleTTL: "72h", want: 72 * time.Hour},
		{name: "zero disables", idleTTL: "0", want: 0},
		{name: "default off under a session ttl below the minimum", sessionTTL: "30s", want: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clearLoadEnv(t)
			t.Setenv("SESSION_TTL", test.sessionTTL)
			t.Setenv("SESSION_IDLE_TTL", test.idleTTL)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.SessionIdleTTL != test.want {
				t.Fatalf("SessionIdleTTL = %s, want %s", cfg.SessionIdleTTL, test.want)
			}
		})
	}
}
