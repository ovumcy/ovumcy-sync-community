package config

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
)

// MinManagedBridgeTokenBytes is the shortest MANAGED_BRIDGE_TOKEN accepted;
// the bridge routes are unrate-limited, so the token alone must resist guessing.
const MinManagedBridgeTokenBytes = 32

// MinMetricsBearerTokenBytes is the shortest METRICS_BEARER_TOKEN accepted, for
// the same reason: /metrics is deliberately unrate-limited.
const MinMetricsBearerTokenBytes = 32

// MinLapsedAccountGracePeriod is the shortest LAPSED_ACCOUNT_GRACE_PERIOD
// accepted. The window is a retention promise to a lapsed subscriber, and Go
// durations have no day unit, so "60m" or "60s" typed for "60 days" would erase
// the account within one sweep of the lapse signal.
const MinLapsedAccountGracePeriod = 24 * time.Hour

// MinInactiveAccountRetention is the shortest non-zero
// INACTIVE_ACCOUNT_RETENTION accepted. The setting erases a self-hosted
// owner's data after a quiet spell, and with no day unit in Go durations a
// "90m" typed for "90 days" would erase every account idle for two hours.
const MinInactiveAccountRetention = 30 * 24 * time.Hour

// MaxBlobBytesCeiling is the largest MAX_BLOB_BYTES accepted (64 MiB). A
// blob transfer peaks near 7x its size in heap and four run at once, so the
// ceiling holds blob work near 1.75 GiB; the PUT body cap (base64 of
// MAX_BLOB_BYTES plus 8 KiB, about 85 MiB at the ceiling) follows from it.
const MaxBlobBytesCeiling = 64 << 20

// MaxRateLimitWindow is the longest AUTH_RATE_LIMIT_WINDOW and
// SYNC_RATE_LIMIT_WINDOW accepted. A window typed in the wrong unit ("15m"
// meant, "15h" or "15000h" typed) would keep every bucket, and the memory
// behind it, for far longer than any rate limit needs.
const MaxRateLimitWindow = 24 * time.Hour

// DefaultSessionIdleTTL is the SESSION_IDLE_TTL default: two weeks without an
// authenticated request ends a session.
const DefaultSessionIdleTTL = 14 * 24 * time.Hour

// MinSessionIdleTTL is the shortest non-zero SESSION_IDLE_TTL: a shorter bound
// would end a session between a step-up's verification and its write.
const MinSessionIdleTTL = time.Minute

// PASSWORD_RESET_TOTP_DELAY bounds. The delay is how long a recovery-code
// reset of a TOTP-enrolled account that presents no TOTP code is held: the
// owner's window to cancel it from a signed-in device. The floor keeps that
// window at a full day whatever the operator sets; the ceiling catches a unit
// typo that would leave a locked-out owner waiting for months.
const (
	DefaultPasswordResetTOTPDelay = 48 * time.Hour
	MinPasswordResetTOTPDelay     = 24 * time.Hour
	MaxPasswordResetTOTPDelay     = 720 * time.Hour
)

type Config struct {
	BindAddr   string
	DBPath     string
	SessionTTL time.Duration
	// SessionIdleTTL, from SESSION_IDLE_TTL (default 336h, or SESSION_TTL
	// when that is shorter), ends a session that has not made an
	// authenticated request for that long, ahead of its absolute SESSION_TTL.
	// Zero disables the idle bound; it may not exceed SessionTTL.
	SessionIdleTTL      time.Duration
	MaxDevices          int
	MaxBlobBytes        int
	AuthRateLimitCount  int
	AuthRateLimitWindow time.Duration
	// MaxSessionsPerAccount, from MAX_SESSIONS_PER_ACCOUNT (default the
	// larger of 10 and twice MAX_DEVICES), caps an account's live sessions:
	// a sign-in past it revokes the oldest. Below MAX_DEVICES is refused, as
	// attached devices would then evict one another on every sign-in.
	MaxSessionsPerAccount int
	SyncRateLimitCount    int
	SyncRateLimitWindow   time.Duration
	ManagedBridgeToken    string
	MetricsEnabled        bool
	LogClientIP           bool
	MetricsBearerToken    string
	AllowedOrigins        []string
	AllowedHosts          []string
	TrustedProxyCIDRs     []string
	// RegistrationEnabled, from REGISTRATION_ENABLED (default true), gates
	// POST /auth/register. A single-user self-hosted server sets it false once
	// its own account exists, so a public URL does not hand accounts to anyone
	// who finds it. A value strconv.ParseBool rejects fails startup rather
	// than falling back to open registration.
	RegistrationEnabled bool
	// MaxAccounts, from MAX_ACCOUNTS (default 0 = unlimited), caps the
	// self-hosted accounts POST /auth/register may create; registration past
	// it answers 403 account_limit_reached. Managed-bridge accounts are not
	// counted and the bridge is not gated by it.
	MaxAccounts int
	// FieldEncryptionKey holds the master key used to encrypt privacy-sensitive
	// account-row fields (currently the TOTP secret) and the server's sign-in
	// keys; HKDF derives a 32-byte key from it, so any length >= 32 bytes is
	// accepted. The server REQUIRES it when any account has TOTP enabled, and
	// does not start without it once the sign-in keys are encrypted. The env var
	// FIELD_ENCRYPTION_KEY must carry a hex string of at least 32 bytes
	// (>= 64 hex chars); a key of all zero bytes stops startup.
	FieldEncryptionKey []byte
	// FieldEncryptionKeyPrevious lists earlier field-encryption keys, newest
	// first, that a stored value may still be encrypted under. FIELD_ENCRYPTION_KEY_PREVIOUS
	// carries them comma-separated, each held to the same rules as the current
	// key. A TOTP secret read under one of them is re-encrypted under the
	// current key on the next successful TOTP verify, the sign-in keys at the
	// next start. It needs FIELD_ENCRYPTION_KEY set.
	FieldEncryptionKeyPrevious [][]byte
	// TOTPIssuer is the issuer label embedded in TOTP otpauth:// provisioning
	// URIs. It controls how authenticator apps label the account in the user's
	// vault. Defaults to "ovumcy-sync-community" but operators with custom
	// branding can override via TOTP_ISSUER.
	TOTPIssuer string
	// LapsedAccountGracePeriod is how long a managed account is kept after its
	// entitlement-lapse marker (accounts.lapsed_at, set by the managed
	// bridge's POST /managed/accounts/{account_id}/premium lapse signal) is
	// recorded before the purge-lapsed-accounts CLI subcommand erases it. A
	// reactivation signal (resubscribe) clears the marker at any point before the
	// grace period elapses, so this is purely a data-minimization window, not
	// a product feature deadline. One default for managed-cloud and
	// self-hosted deployments, operator-tunable via
	// LAPSED_ACCOUNT_GRACE_PERIOD. Defaults to 60 days.
	LapsedAccountGracePeriod time.Duration
	// LapsedAccountSweepInterval, from LAPSED_ACCOUNT_SWEEP_INTERVAL (default
	// 24h), paces the in-process purge of accounts whose grace period has
	// elapsed. It exists because retention that depends on an operator
	// remembering to schedule the purge-lapsed-accounts cron is retention that
	// silently does not happen: the managed side signals a lapse, this server
	// records it and starts the clock, and without a trigger the data is then
	// kept forever. The sweep is idempotent, so a deployment that also runs
	// the cron is unaffected.
	//
	// Set to 0 to disable the in-process sweep and leave the subcommand as the
	// only trigger. That is also the rollback: it takes effect on restart, with
	// no new image.
	LapsedAccountSweepInterval time.Duration
	// LapsedAccountSweepLimit, from LAPSED_ACCOUNT_SWEEP_LIMIT (default 0 =
	// the store's own default page size), is the page size one in-process
	// sweep run lists candidates in; the run pages until it has drained every
	// eligible account. serve raises a value below
	// services.MinLapsedAccountSweepPage to it.
	LapsedAccountSweepLimit int
	// LapsedAccountSweepMaxDeletes, from LAPSED_ACCOUNT_SWEEP_MAX_DELETES
	// (default 0 = unbounded), caps how many accounts one sweep run erases.
	// The run otherwise drains every eligible account, so a host clock that
	// jumps past the grace period would erase every in-grace lapsed account in
	// one run; a cap spreads that over runs and leaves time to react. The
	// purge-lapsed-accounts -max-deletes flag overrides it for one CLI run.
	LapsedAccountSweepMaxDeletes int
	// InactiveAccountRetention, from INACTIVE_ACCOUNT_RETENTION (default 0 =
	// off), erases a self-hosted account and every row it owns once it has
	// not been used for this long: no sign-in, no authenticated request, no
	// device, blob or recovery-key write. Managed accounts are never
	// affected. When set it must be at least MinInactiveAccountRetention.
	InactiveAccountRetention time.Duration
	// ExpiredRowsSweepInterval, from EXPIRED_ROWS_SWEEP_INTERVAL (default
	// 24h), paces the in-process deletion of rows whose expiry has passed —
	// sessions, password-reset tokens, and TOTP challenges. Every read path
	// already enforces expiry at use time, so this is data minimization for
	// the only tables that otherwise grow without bound, not a security
	// boundary. Deliberately not validated as positive: a non-positive value
	// disables the sweep, and that is the rollback lever — effective on
	// restart, with no new image.
	ExpiredRowsSweepInterval time.Duration
	// ExpiredRowsSweepLimit, from EXPIRED_ROWS_SWEEP_LIMIT (default 0 = the
	// store's own default page size), caps rows per delete statement; a run
	// repeats the statement per table until the backlog is drained.
	ExpiredRowsSweepLimit int
	// HTTPReadTimeout / HTTPWriteTimeout bound a single HTTP request's full
	// read and write windows (HTTP_READ_TIMEOUT, default 10s;
	// HTTP_WRITE_TIMEOUT, default 15s). Together with MAX_BLOB_BYTES they cap
	// how slow a client may be while still moving a full-size blob — raise
	// them when serving large blobs over slow links (see
	// docs/self-hosting.md). Header-level slow-loris stays bounded separately
	// by the server's fixed ReadHeaderTimeout.
	HTTPReadTimeout  time.Duration
	HTTPWriteTimeout time.Duration
	// PasswordResetTOTPDelay, from PASSWORD_RESET_TOTP_DELAY (default 48h,
	// MinPasswordResetTOTPDelay to MaxPasswordResetTOTPDelay), is how long a
	// code-less recovery-code reset of a TOTP-enrolled account is held. Zero
	// in a Config built in code means the default; Load never yields zero.
	PasswordResetTOTPDelay time.Duration
	// AllowDevPlaceholderSecrets (ALLOW_DEV_PLACEHOLDER_SECRETS, default false)
	// admits a bearer token published in a public dev overlay, for a throwaway
	// local stack only; startup logs a warning while it is set.
	AllowDevPlaceholderSecrets bool
	// TLSCertFile / TLSKeyFile (TLS_CERT_FILE, TLS_KEY_FILE; both or neither)
	// turn the listener into a direct TLS one (1.2 minimum), so the bridge and
	// metrics hop can be encrypted end to end without a mesh or a sidecar.
	// TLSClientCAFile (TLS_CLIENT_CA_FILE) additionally requires a client
	// certificate signed by that CA (mTLS). Empty = plain HTTP, as before.
	TLSCertFile     string
	TLSKeyFile      string
	TLSClientCAFile string
	// TLSTerminatedUpstream (TLS_TERMINATED_UPSTREAM, default false) states that
	// a proxy in front terminates TLS for every client. It only licenses
	// HSTS_MAX_AGE; it changes nothing about the listener.
	TLSTerminatedUpstream bool
	// HSTSMaxAge, from HSTS_MAX_AGE in seconds, adds Strict-Transport-Security
	// to every response. 0 (unset) sends no header. Refused unless the TLS
	// listener is on or TLS_TERMINATED_UPSTREAM=true, because the header on a
	// deployment that does not serve HTTPS locks browsers out.
	HSTSMaxAge int
}

// MaxHSTSMaxAge is the largest HSTS_MAX_AGE accepted (two years); a larger
// number is almost always a unit slip.
const MaxHSTSMaxAge = 63072000

// TLSEnabled reports whether the process serves TLS itself.
func (c Config) TLSEnabled() bool {
	return c.TLSCertFile != "" && c.TLSKeyFile != ""
}

// secretFromEnv reads the secret NAME from the environment, or from the file
// named by NAME_FILE (a Docker or Compose secret). Both set is refused, an
// unreadable or empty file is refused, and no error carries the value.
func secretFromEnv(name string) (string, error) {
	direct := os.Getenv(name)
	path := strings.TrimSpace(os.Getenv(name + "_FILE"))
	if path == "" {
		return direct, nil
	}
	if direct != "" {
		return "", fmt.Errorf("%s and %s_FILE are both set; set only one", name, name)
	}
	data, err := os.ReadFile(path) // #nosec G304 G703 -- the path is the operator's own deployment setting (a mounted secret file), never request input
	if err != nil {
		return "", fmt.Errorf("%s_FILE cannot be read: %w", name, errors.Unwrap(err))
	}
	value := strings.TrimRight(string(data), "\r\n")
	if strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("%s_FILE is empty", name)
	}
	return value, nil
}

// certReloader serves the listener's key pair and reloads it when either
// file's modification time or size changes, so a renewed certificate is used
// without a restart. A pair that fails to load keeps the previous one.
type certReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	current           *tls.Certificate
	stamp             string
	failedStamp       string
	checked           time.Time
}

// certReloadCheckInterval bounds how often a handshake stats the files.
const certReloadCheckInterval = time.Minute

func certFilesStamp(certFile, keyFile string) string {
	var stamp strings.Builder
	for _, path := range []string{certFile, keyFile} {
		if info, err := os.Stat(path); err == nil {
			fmt.Fprintf(&stamp, "%d:%d;", info.ModTime().UnixNano(), info.Size())
		} else {
			// Never empty, so a vanished pair differs from failedStamp's zero value.
			stamp.WriteString("missing;")
		}
	}
	return stamp.String()
}

func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := time.Now(); now.Sub(r.checked) >= certReloadCheckInterval {
		r.checked = now
		if stamp := certFilesStamp(r.certFile, r.keyFile); stamp != r.stamp {
			if pair, err := tls.LoadX509KeyPair(r.certFile, r.keyFile); err == nil {
				r.current, r.stamp = &pair, stamp
			} else if stamp != r.failedStamp {
				// Once per changed file set, so a broken renewal is seen
				// before the served certificate expires.
				r.failedStamp = stamp
				logging.Errorf("tls: the changed TLS_CERT_FILE / TLS_KEY_FILE pair cannot be loaded; still serving the previous certificate")
			}
		}
	}
	return r.current, nil
}

// TLSConfig loads the listener's certificate and optional client CA; nil when
// the TLS listener is off. serve calls it before opening the database, so an
// unreadable or invalid file stops startup. The certificate is reloaded from
// disk after a renewal (certReloader).
func (c Config) TLSConfig() (*tls.Config, error) {
	if !c.TLSEnabled() {
		return nil, nil
	}
	pair, err := tls.LoadX509KeyPair(c.TLSCertFile, c.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("TLS_CERT_FILE / TLS_KEY_FILE cannot be loaded as a certificate and key pair")
	}
	reloader := &certReloader{certFile: c.TLSCertFile, keyFile: c.TLSKeyFile, current: &pair, stamp: certFilesStamp(c.TLSCertFile, c.TLSKeyFile)}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: reloader.get}
	// Certificates stays empty on purpose: with a static pair set, a handshake
	// without SNI would keep serving the startup certificate after a renewal.
	if c.TLSClientCAFile != "" {
		pem, err := os.ReadFile(c.TLSClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("TLS_CLIENT_CA_FILE cannot be read: %w", errors.Unwrap(err))
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("TLS_CLIENT_CA_FILE holds no PEM certificate")
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

func Load() (Config, error) {
	sessionTTL, err := durationFromEnv("SESSION_TTL", 720*time.Hour)
	if err != nil {
		return Config{}, err
	}

	// The default never exceeds a shortened SESSION_TTL, so an existing
	// deployment that only lowered SESSION_TTL keeps starting; under
	// MinSessionIdleTTL the absolute expiry already ends sessions sooner, so
	// the default bound is off rather than invalid.
	defaultIdle := min(DefaultSessionIdleTTL, sessionTTL)
	if defaultIdle < MinSessionIdleTTL {
		defaultIdle = 0
	}
	sessionIdleTTL, err := durationFromEnv("SESSION_IDLE_TTL", defaultIdle)
	if err != nil {
		return Config{}, err
	}

	maxDevices, err := intFromEnv("MAX_DEVICES", 5)
	if err != nil {
		return Config{}, err
	}

	maxBlobBytes, err := intFromEnv("MAX_BLOB_BYTES", 16<<20)
	if err != nil {
		return Config{}, err
	}

	authRateLimitCount, err := intFromEnv("AUTH_RATE_LIMIT_COUNT", 5)
	if err != nil {
		return Config{}, err
	}

	authRateLimitWindow, err := durationFromEnv("AUTH_RATE_LIMIT_WINDOW", 15*time.Minute)
	if err != nil {
		return Config{}, err
	}

	// Derived from MAX_DEVICES so an operator who raised it does not fail
	// validation (and every subcommand) on upgrade.
	maxSessionsPerAccount, err := intFromEnv("MAX_SESSIONS_PER_ACCOUNT", max(10, 2*maxDevices))
	if err != nil {
		return Config{}, err
	}

	syncRateLimitCount, err := intFromEnv("SYNC_RATE_LIMIT_COUNT", 10)
	if err != nil {
		return Config{}, err
	}

	syncRateLimitWindow, err := durationFromEnv("SYNC_RATE_LIMIT_WINDOW", time.Minute)
	if err != nil {
		return Config{}, err
	}

	maxAccounts, err := nonNegativeIntFromEnv("MAX_ACCOUNTS", 0)
	if err != nil {
		return Config{}, err
	}

	metricsEnabled, err := boolFromEnv("METRICS_ENABLED", false)
	if err != nil {
		return Config{}, err
	}

	logClientIP, err := boolFromEnv("LOG_CLIENT_IP", false)
	if err != nil {
		return Config{}, err
	}

	registrationEnabled, err := boolFromEnv("REGISTRATION_ENABLED", true)
	if err != nil {
		return Config{}, err
	}

	allowDevPlaceholderSecrets, err := boolFromEnv("ALLOW_DEV_PLACEHOLDER_SECRETS", false)
	if err != nil {
		return Config{}, err
	}

	fieldKey, err := fieldEncryptionKeyFromEnv("FIELD_ENCRYPTION_KEY")
	if err != nil {
		return Config{}, err
	}

	managedBridgeToken, err := secretFromEnv("MANAGED_BRIDGE_TOKEN")
	if err != nil {
		return Config{}, err
	}
	metricsBearerToken, err := secretFromEnv("METRICS_BEARER_TOKEN")
	if err != nil {
		return Config{}, err
	}

	tlsTerminatedUpstream, err := boolFromEnv("TLS_TERMINATED_UPSTREAM", false)
	if err != nil {
		return Config{}, err
	}
	hstsMaxAge, err := nonNegativeIntFromEnv("HSTS_MAX_AGE", 0)
	if err != nil {
		return Config{}, err
	}

	previousFieldKeys, err := previousFieldEncryptionKeysFromEnv("FIELD_ENCRYPTION_KEY_PREVIOUS")
	if err != nil {
		return Config{}, err
	}

	lapsedAccountGracePeriod, err := durationFromEnv("LAPSED_ACCOUNT_GRACE_PERIOD", 60*24*time.Hour)
	if err != nil {
		return Config{}, err
	}

	lapsedAccountSweepInterval, err := durationFromEnv("LAPSED_ACCOUNT_SWEEP_INTERVAL", 24*time.Hour)
	if err != nil {
		return Config{}, err
	}
	// 0 — explicit or unset — means "use the store's own default page size";
	// only negative values and parse failures are rejected. The on/off lever
	// for the sweep is the interval above, never the limit.
	lapsedAccountSweepLimit, err := nonNegativeIntFromEnv("LAPSED_ACCOUNT_SWEEP_LIMIT", 0)
	if err != nil {
		return Config{}, err
	}

	// Unset keeps the unbounded drain (0 in Config). An explicit value must be
	// a positive cap: "0" reads as "delete nothing" to one operator and
	// "no cap" to another, and the second reading is the destructive one, so
	// the ambiguous spelling stops startup instead of picking one.
	lapsedAccountSweepMaxDeletes := 0
	if os.Getenv("LAPSED_ACCOUNT_SWEEP_MAX_DELETES") != "" {
		lapsedAccountSweepMaxDeletes, err = intFromEnv("LAPSED_ACCOUNT_SWEEP_MAX_DELETES", 0)
		if err != nil {
			return Config{}, err
		}
	}

	inactiveAccountRetention, err := durationFromEnv("INACTIVE_ACCOUNT_RETENTION", 0)
	if err != nil {
		return Config{}, err
	}

	expiredRowsSweepInterval, err := durationFromEnv("EXPIRED_ROWS_SWEEP_INTERVAL", 24*time.Hour)
	if err != nil {
		return Config{}, err
	}

	// Same contract as the lapsed-account sweep limit above: 0 — explicit or
	// unset — means the store's own default page size.
	expiredRowsSweepLimit, err := nonNegativeIntFromEnv("EXPIRED_ROWS_SWEEP_LIMIT", 0)
	if err != nil {
		return Config{}, err
	}

	httpReadTimeout, err := positiveDurationFromEnv("HTTP_READ_TIMEOUT", 10*time.Second)
	if err != nil {
		return Config{}, err
	}

	httpWriteTimeout, err := positiveDurationFromEnv("HTTP_WRITE_TIMEOUT", 15*time.Second)
	if err != nil {
		return Config{}, err
	}

	passwordResetTOTPDelay, err := positiveDurationFromEnv("PASSWORD_RESET_TOTP_DELAY", DefaultPasswordResetTOTPDelay)
	if err != nil {
		return Config{}, err
	}

	// A set ALLOWED_HOSTS that lists no host (",") would parse to nil, which
	// the host gate reads as "no allowlist": a typo must not switch it off.
	allowedHosts := csvListFromEnv("ALLOWED_HOSTS")
	if os.Getenv("ALLOWED_HOSTS") != "" && len(allowedHosts) == 0 {
		return Config{}, fmt.Errorf("ALLOWED_HOSTS is set but lists no host; unset it to disable the host check")
	}

	cfg := Config{
		BindAddr:                   stringFromEnv("BIND_ADDR", ":8080"),
		DBPath:                     stringFromEnv("DB_PATH", "./data/ovumcy-sync-community.sqlite"),
		SessionTTL:                 sessionTTL,
		SessionIdleTTL:             sessionIdleTTL,
		MaxDevices:                 maxDevices,
		MaxBlobBytes:               maxBlobBytes,
		AuthRateLimitCount:         authRateLimitCount,
		AuthRateLimitWindow:        authRateLimitWindow,
		MaxSessionsPerAccount:      maxSessionsPerAccount,
		SyncRateLimitCount:         syncRateLimitCount,
		SyncRateLimitWindow:        syncRateLimitWindow,
		ManagedBridgeToken:         managedBridgeToken,
		MetricsEnabled:             metricsEnabled,
		MetricsBearerToken:         metricsBearerToken,
		LogClientIP:                logClientIP,
		AllowedOrigins:             csvListFromEnv("ALLOWED_ORIGINS"),
		AllowedHosts:               allowedHosts,
		TrustedProxyCIDRs:          csvListFromEnv("TRUSTED_PROXY_CIDRS"),
		RegistrationEnabled:        registrationEnabled,
		MaxAccounts:                maxAccounts,
		FieldEncryptionKey:         fieldKey,
		FieldEncryptionKeyPrevious: previousFieldKeys,
		TOTPIssuer:                 stringFromEnv("TOTP_ISSUER", "ovumcy-sync-community"),
		LapsedAccountGracePeriod:   lapsedAccountGracePeriod,
		LapsedAccountSweepInterval: lapsedAccountSweepInterval,
		LapsedAccountSweepLimit:    lapsedAccountSweepLimit,
		ExpiredRowsSweepInterval:   expiredRowsSweepInterval,
		ExpiredRowsSweepLimit:      expiredRowsSweepLimit,
		HTTPReadTimeout:            httpReadTimeout,
		HTTPWriteTimeout:           httpWriteTimeout,
		PasswordResetTOTPDelay:     passwordResetTOTPDelay,

		LapsedAccountSweepMaxDeletes: lapsedAccountSweepMaxDeletes,
		InactiveAccountRetention:     inactiveAccountRetention,
		AllowDevPlaceholderSecrets:   allowDevPlaceholderSecrets,
		TLSCertFile:                  strings.TrimSpace(os.Getenv("TLS_CERT_FILE")),
		TLSKeyFile:                   strings.TrimSpace(os.Getenv("TLS_KEY_FILE")),
		TLSClientCAFile:              strings.TrimSpace(os.Getenv("TLS_CLIENT_CA_FILE")),
		TLSTerminatedUpstream:        tlsTerminatedUpstream,
		HSTSMaxAge:                   hstsMaxAge,
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func fieldEncryptionKeyFromEnv(name string) ([]byte, error) {
	fromEnv, err := secretFromEnv(name)
	if err != nil {
		return nil, err
	}
	raw := strings.TrimSpace(fromEnv)
	if raw == "" {
		return nil, nil
	}
	return decodeFieldEncryptionKey(name, raw)
}

func decodeFieldEncryptionKey(name, raw string) ([]byte, error) {
	decoded, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		// The decoder's error quotes the offending character, which is a
		// character of the key: report the shape of the problem only.
		return nil, fmt.Errorf("%s must be a hex-encoded byte string", name)
	}
	if len(decoded) < 32 {
		return nil, fmt.Errorf(
			"%s must decode to at least 32 bytes (got %d); generate one with `openssl rand -hex 32`",
			name,
			len(decoded),
		)
	}
	return decoded, nil
}

// previousFieldEncryptionKeysFromEnv parses the comma-separated list of earlier
// field-encryption keys. An empty entry (a stray comma) is refused rather than
// skipped, so a truncated list does not silently drop a key.
func previousFieldEncryptionKeysFromEnv(name string) ([][]byte, error) {
	fromEnv, err := secretFromEnv(name)
	if err != nil {
		return nil, err
	}
	raw := strings.TrimSpace(fromEnv)
	if raw == "" {
		return nil, nil
	}
	var keys [][]byte
	for _, part := range strings.Split(raw, ",") {
		if strings.TrimSpace(part) == "" {
			return nil, fmt.Errorf("%s must not contain an empty entry", name)
		}
		decoded, err := decodeFieldEncryptionKey(name, part)
		if err != nil {
			return nil, err
		}
		keys = append(keys, decoded)
	}
	return keys, nil
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.BindAddr) == "" {
		return fmt.Errorf("BIND_ADDR must not be empty")
	}
	if strings.TrimSpace(c.DBPath) == "" {
		return fmt.Errorf("DB_PATH must not be empty")
	}
	if c.SessionTTL <= 0 {
		return fmt.Errorf("SESSION_TTL must be positive")
	}
	if c.SessionIdleTTL < 0 {
		return fmt.Errorf("SESSION_IDLE_TTL must not be negative (0 disables the idle bound)")
	}
	if c.SessionIdleTTL > 0 && c.SessionIdleTTL < MinSessionIdleTTL {
		return fmt.Errorf("SESSION_IDLE_TTL must be 0 or at least 1m")
	}
	if c.SessionIdleTTL > c.SessionTTL {
		return fmt.Errorf("SESSION_IDLE_TTL must not exceed SESSION_TTL")
	}
	if c.MaxDevices <= 0 {
		return fmt.Errorf("MAX_DEVICES must be positive")
	}
	if c.MaxBlobBytes <= 0 {
		return fmt.Errorf("MAX_BLOB_BYTES must be positive")
	}
	if c.MaxBlobBytes > MaxBlobBytesCeiling {
		return fmt.Errorf("MAX_BLOB_BYTES must be at most %d (a transfer peaks near 7x its size in memory)", MaxBlobBytesCeiling)
	}
	if c.AuthRateLimitCount <= 0 {
		return fmt.Errorf("AUTH_RATE_LIMIT_COUNT must be positive")
	}
	if c.AuthRateLimitWindow <= 0 {
		return fmt.Errorf("AUTH_RATE_LIMIT_WINDOW must be positive")
	}
	if c.AuthRateLimitWindow > MaxRateLimitWindow {
		return fmt.Errorf("AUTH_RATE_LIMIT_WINDOW must be at most %s", MaxRateLimitWindow)
	}
	if c.MaxSessionsPerAccount < c.MaxDevices {
		return fmt.Errorf("MAX_SESSIONS_PER_ACCOUNT must be at least MAX_DEVICES")
	}
	if c.SyncRateLimitCount <= 0 {
		return fmt.Errorf("SYNC_RATE_LIMIT_COUNT must be positive")
	}
	if c.SyncRateLimitWindow <= 0 {
		return fmt.Errorf("SYNC_RATE_LIMIT_WINDOW must be positive")
	}
	if c.SyncRateLimitWindow > MaxRateLimitWindow {
		return fmt.Errorf("SYNC_RATE_LIMIT_WINDOW must be at most %s", MaxRateLimitWindow)
	}
	// The server trims the bridge token and treats empty as "bridge disabled",
	// so the floor applies to the trimmed value only when it is set.
	if token := strings.TrimSpace(c.ManagedBridgeToken); token != "" && len(token) < MinManagedBridgeTokenBytes {
		return fmt.Errorf(
			"MANAGED_BRIDGE_TOKEN must be at least %d bytes (got %d); generate one with `openssl rand -hex 32`",
			MinManagedBridgeTokenBytes,
			len(token),
		)
	}
	if strings.TrimSpace(c.MetricsBearerToken) != "" && !c.MetricsEnabled {
		return fmt.Errorf("METRICS_BEARER_TOKEN requires METRICS_ENABLED=true")
	}
	if token := strings.TrimSpace(c.MetricsBearerToken); token != "" && len(token) < MinMetricsBearerTokenBytes {
		return fmt.Errorf(
			"METRICS_BEARER_TOKEN must be at least %d bytes (got %d); generate one with `openssl rand -hex 32`",
			MinMetricsBearerTokenBytes,
			len(token),
		)
	}
	// The two bearer secrets guard different surfaces (the managed bridge and
	// the metrics scrape); one value for both lets a scraper act as the bridge.
	if bridge := strings.TrimSpace(c.ManagedBridgeToken); bridge != "" && bridge == strings.TrimSpace(c.MetricsBearerToken) {
		return fmt.Errorf("MANAGED_BRIDGE_TOKEN and METRICS_BEARER_TOKEN must be different values")
	}
	if token := strings.TrimSpace(c.ManagedBridgeToken); token != "" && weakBearerToken(token) {
		return fmt.Errorf("MANAGED_BRIDGE_TOKEN looks like a placeholder (a repeating pattern or an example word); generate one with `openssl rand -hex 32`")
	}
	if token := strings.TrimSpace(c.MetricsBearerToken); token != "" && weakBearerToken(token) {
		return fmt.Errorf("METRICS_BEARER_TOKEN looks like a placeholder (a repeating pattern or an example word); generate one with `openssl rand -hex 32`")
	}
	if c.refusesDevPlaceholder(c.ManagedBridgeToken) {
		return fmt.Errorf("MANAGED_BRIDGE_TOKEN is a dev-only placeholder (published in a public compose overlay, or marked dev-only); generate one with `openssl rand -hex 32`, or set ALLOW_DEV_PLACEHOLDER_SECRETS=true on a throwaway local stack running the published value")
	}
	if c.refusesDevPlaceholder(c.MetricsBearerToken) {
		return fmt.Errorf("METRICS_BEARER_TOKEN is a dev-only placeholder (published in a public compose overlay, or marked dev-only); generate one with `openssl rand -hex 32`, or set ALLOW_DEV_PLACEHOLDER_SECRETS=true on a throwaway local stack running the published value")
	}
	for _, value := range c.AllowedOrigins {
		if err := validateAllowedOrigin(value); err != nil {
			return fmt.Errorf("ALLOWED_ORIGINS entry %q is invalid: %w", value, err)
		}
	}
	for _, value := range c.AllowedHosts {
		if _, err := ParseAllowedHostEntry(value); err != nil {
			return fmt.Errorf("ALLOWED_HOSTS entry %q is invalid: %w", value, err)
		}
	}
	for _, value := range c.TrustedProxyCIDRs {
		if _, err := ParseTrustedProxyCIDR(value); err != nil {
			return fmt.Errorf("TRUSTED_PROXY_CIDRS entry %q is invalid: %w", value, err)
		}
	}
	// An unauthenticated /metrics is one reverse-proxy rule away from public,
	// and the edge block is not something this process can verify.
	if c.MetricsEnabled && strings.TrimSpace(c.MetricsBearerToken) == "" {
		return fmt.Errorf("METRICS_ENABLED=true requires METRICS_BEARER_TOKEN")
	}
	if c.PasswordResetTOTPDelay != 0 &&
		(c.PasswordResetTOTPDelay < MinPasswordResetTOTPDelay || c.PasswordResetTOTPDelay > MaxPasswordResetTOTPDelay) {
		return fmt.Errorf("PASSWORD_RESET_TOTP_DELAY must be between %s and %s", MinPasswordResetTOTPDelay, MaxPasswordResetTOTPDelay)
	}
	if c.LapsedAccountGracePeriod < MinLapsedAccountGracePeriod {
		return fmt.Errorf("LAPSED_ACCOUNT_GRACE_PERIOD must be at least %s", MinLapsedAccountGracePeriod)
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return fmt.Errorf("TLS_CERT_FILE and TLS_KEY_FILE must be set together")
	}
	if c.TLSClientCAFile != "" && !c.TLSEnabled() {
		return fmt.Errorf("TLS_CLIENT_CA_FILE requires TLS_CERT_FILE and TLS_KEY_FILE")
	}
	if c.HSTSMaxAge < 0 || c.HSTSMaxAge > MaxHSTSMaxAge {
		return fmt.Errorf("HSTS_MAX_AGE must be between 0 and %d seconds", MaxHSTSMaxAge)
	}
	if c.HSTSMaxAge > 0 && !c.TLSEnabled() && !c.TLSTerminatedUpstream {
		return fmt.Errorf("HSTS_MAX_AGE requires TLS_CERT_FILE and TLS_KEY_FILE, or TLS_TERMINATED_UPSTREAM=true")
	}
	if c.InactiveAccountRetention != 0 && c.InactiveAccountRetention < MinInactiveAccountRetention {
		return fmt.Errorf("INACTIVE_ACCOUNT_RETENTION must be 0 (off) or at least %s", MinInactiveAccountRetention)
	}
	// A placeholder key leaves every stored TOTP secret readable by anyone
	// holding the database.
	if len(c.FieldEncryptionKey) > 0 && allZeroBytes(c.FieldEncryptionKey) {
		return fmt.Errorf("FIELD_ENCRYPTION_KEY must not be all zero bytes; generate one with `openssl rand -hex 32`")
	}
	// A repeating pattern (the example key a script or a copied snippet
	// carries, "abab…") passes every length check and is public knowledge.
	if len(c.FieldEncryptionKey) > 0 && hasShortPeriod(c.FieldEncryptionKey) {
		return fmt.Errorf("FIELD_ENCRYPTION_KEY must not be a repeating pattern (an example or placeholder value); generate one with `openssl rand -hex 32`")
	}
	if len(c.FieldEncryptionKeyPrevious) > 0 && len(c.FieldEncryptionKey) == 0 {
		return fmt.Errorf("FIELD_ENCRYPTION_KEY_PREVIOUS requires FIELD_ENCRYPTION_KEY to be set")
	}
	for i, previous := range c.FieldEncryptionKeyPrevious {
		// The current key listed as previous is a leftover of a rotation that
		// never changed the key; a repeated entry is a copy-paste slip. Both
		// are refused without echoing any key.
		if bytes.Equal(previous, c.FieldEncryptionKey) {
			return fmt.Errorf("FIELD_ENCRYPTION_KEY_PREVIOUS must not contain the current FIELD_ENCRYPTION_KEY")
		}
		for _, earlier := range c.FieldEncryptionKeyPrevious[:i] {
			if bytes.Equal(previous, earlier) {
				return fmt.Errorf("FIELD_ENCRYPTION_KEY_PREVIOUS must not list the same key twice")
			}
		}
		if allZeroBytes(previous) {
			return fmt.Errorf("FIELD_ENCRYPTION_KEY_PREVIOUS must not contain an all-zero key")
		}
		if hasShortPeriod(previous) {
			return fmt.Errorf("FIELD_ENCRYPTION_KEY_PREVIOUS must not contain a repeating pattern (an example or placeholder value)")
		}
	}

	return nil
}

// validateAllowedOrigin accepts exactly scheme://host[:port] with an http or
// https scheme: the shape of a browser's Origin header, which the server
// compares byte for byte. `null` would admit every opaque origin (sandboxed
// iframes, file: pages); the rest (*, a path, a query, a fragment, userinfo)
// can never match a real Origin and is a mistyped entry. Browsers serialize
// the host in lower case and omit a default port, so an upper-case host, an
// explicit :80 on http or :443 on https, or a zero-padded port is refused too.
func validateAllowedOrigin(value string) error {
	scheme, rest, ok := "http", "", false
	if rest, ok = strings.CutPrefix(value, "http://"); !ok {
		scheme = "https"
		rest, ok = strings.CutPrefix(value, "https://")
	}
	if !ok || rest == "" || rest != strings.ToLower(rest) || strings.ContainsAny(rest, "/?#@*\\ \t") {
		return errOriginShape
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" || parsed.Host != rest {
		return errOriginShape
	}
	if port := parsed.Port(); port != "" {
		n, convErr := strconv.Atoi(port)
		if convErr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port ||
			(scheme == "http" && n == 80) || (scheme == "https" && n == 443) {
			return errOriginShape
		}
	} else if strings.HasSuffix(rest, ":") {
		return errOriginShape
	}
	return nil
}

var errOriginShape = errors.New("must be exactly scheme://host[:port] as a browser sends it: http or https, lower-case host, no default port")

// maxWeakKeyPeriod is the longest repeating block hasShortPeriod treats as a
// placeholder: the repository's own example key repeats an 8-byte block, and a
// random key matching any period up to this bound has probability ~256^-24.
const maxWeakKeyPeriod = 8

// hasShortPeriod reports whether b is one block of at most maxWeakKeyPeriod
// bytes repeated (a partial last block included).
func hasShortPeriod(b []byte) bool {
	for period := 1; period <= maxWeakKeyPeriod && period < len(b); period++ {
		repeats := true
		for i := period; i < len(b); i++ {
			if b[i] != b[i-period] {
				repeats = false
				break
			}
		}
		if repeats {
			return true
		}
	}
	return false
}

// minBearerTokenDistinctBytes is the fewest distinct byte values a bearer
// token may carry; `openssl rand -hex 32` carries ~15 of its 16 hex digits.
const minBearerTokenDistinctBytes = 8

// placeholderTokenMarkers are substrings of the values a template or a
// copied snippet leaves in a secret slot.
var placeholderTokenMarkers = []string{"changeme", "change-me", "change_me", "placeholder", "replace-me", "replace_me", "replaceme", "your-token", "your_token", "example"}

// weakBearerToken reports a token that clears the length floor yet is a
// placeholder: too few distinct bytes ("aaaa…", "abab…") or a marker word.
func weakBearerToken(token string) bool {
	if distinctBytes(token) < minBearerTokenDistinctBytes {
		return true
	}
	lower := strings.ToLower(token)
	for _, marker := range placeholderTokenMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// publishedDevBearerTokenSHA256 holds SHA-256 digests of bearer tokens a
// public dev overlay ships as defaults (ovumcy-managed docker-compose.dev.yml).
// They clear every shape check, so only an exact match catches them; digests
// keep the literals out of production code.
var publishedDevBearerTokenSHA256 = []string{
	"e060f15a52b6710e10fc07c8ecd2797e81b8c1a30f013657d77947624a490859",
}

func publishedDevBearerToken(token string) bool {
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	digest := sha256.Sum256([]byte(token))
	return slices.Contains(publishedDevBearerTokenSHA256, hex.EncodeToString(digest[:]))
}

// devOnlyTokenMarkers catch a published dev token that reached the slot
// altered (quoted by an env file, re-cased), which the digest misses.
var devOnlyTokenMarkers = []string{"dev-only", "dev_only", "not-a-secret", "not_a_secret", "notasecret"}

// refusesDevPlaceholder reports a token that is, or is marked as, a dev-only
// placeholder. The opt-in lifts the refusal for the exact published value
// only, never for a marked variant.
func (c Config) refusesDevPlaceholder(token string) bool {
	if publishedDevBearerToken(token) {
		return !c.AllowDevPlaceholderSecrets
	}
	lower := strings.ToLower(token)
	for _, marker := range devOnlyTokenMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// DevPlaceholderSecretsWarning is the startup warning while
// ALLOW_DEV_PLACEHOLDER_SECRETS is set, naming the variables (never the
// values) that run on a published placeholder; empty when the opt-in is off.
func (c Config) DevPlaceholderSecretsWarning() string {
	if !c.AllowDevPlaceholderSecrets {
		return ""
	}
	var inUse []string
	if publishedDevBearerToken(c.ManagedBridgeToken) {
		inUse = append(inUse, "MANAGED_BRIDGE_TOKEN")
	}
	if publishedDevBearerToken(c.MetricsBearerToken) {
		inUse = append(inUse, "METRICS_BEARER_TOKEN")
	}
	if len(inUse) == 0 {
		return "ALLOW_DEV_PLACEHOLDER_SECRETS is true but no published placeholder is in use; unset it"
	}
	return "ALLOW_DEV_PLACEHOLDER_SECRETS is true and " + strings.Join(inUse, ", ") + " run on a public dev-overlay default; never on a deployment"
}

// minFieldKeyDistinctBytes is the fewest distinct byte values a field key may
// carry; 32 random bytes hold about 30, and fewer than 16 less than once in
// 10^16 keys.
const minFieldKeyDistinctBytes = 16

// WeakFieldKey reports a key typed by hand rather than generated. It is not
// part of Validate: whether a weak key may still run depends on the secrets
// the database already holds under it.
func WeakFieldKey(key []byte) bool {
	return distinctBytes(key) < minFieldKeyDistinctBytes
}

func distinctBytes[T string | []byte](value T) int {
	var seen [256]bool
	distinct := 0
	for i := range len(value) {
		if !seen[value[i]] {
			seen[value[i]] = true
			distinct++
		}
	}
	return distinct
}

func allZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func stringFromEnv(name string, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func boolFromEnv(name string, fallback bool) (bool, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}

	parsed, err := strconv.ParseBool(value)
	if err != nil {
		// The parser's error quotes the raw value: name the variable only.
		return false, fmt.Errorf("parse %s: not a boolean (true or false)", name)
	}

	return parsed, nil
}

func durationFromEnv(name string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}

	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("parse %s: not a duration such as 30s, 15m or 24h", name)
	}

	return parsed, nil
}

func intFromEnv(name string, fallback int) (int, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}

	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("parse %s: not an integer", name)
	}
	if parsed <= 0 {
		return 0, fmt.Errorf("%s must be positive", name)
	}
	return parsed, nil
}

// nonNegativeIntFromEnv is intFromEnv for knobs where an explicit 0 is
// meaningful (for example "use the store's own default") rather than a
// mistake: only negative values and parse failures are rejected.
func nonNegativeIntFromEnv(name string, fallback int) (int, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}

	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("parse %s: not an integer", name)
	}
	if parsed < 0 {
		return 0, fmt.Errorf("%s must not be negative", name)
	}
	return parsed, nil
}

// positiveDurationFromEnv is durationFromEnv for knobs where zero or a
// negative value would silently disable a protection (net/http treats a
// zero timeout as "no timeout at all"): both are rejected.
func positiveDurationFromEnv(name string, fallback time.Duration) (time.Duration, error) {
	parsed, err := durationFromEnv(name, fallback)
	if err != nil {
		return 0, err
	}
	if parsed <= 0 {
		return 0, fmt.Errorf("%s must be positive", name)
	}
	return parsed, nil
}

func csvListFromEnv(name string) []string {
	value := os.Getenv(name)
	if value == "" {
		return nil
	}

	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		result = append(result, trimmed)
	}

	if len(result) == 0 {
		return nil
	}

	return result
}

// Shortest prefix lengths TRUSTED_PROXY_CIDRS accepts outside the
// non-public ranges below. Trusting a wider range lets a large share of the
// internet choose its own rate-limit key, and no proxy deployment needs it: a
// public IPv4 range must be /12 or narrower (the widest range a CDN edge such
// as Cloudflare publishes is a /13), and a public IPv6 range /32 or narrower.
const (
	minTrustedProxyIPv4PrefixBits = 12
	minTrustedProxyIPv6PrefixBits = 32
)

// nonPublicProxyRanges may be trusted up to their own full width — private
// (RFC 1918, unique-local), loopback, CGNAT (RFC 6598) and link-local — because
// no internet client can source traffic from them. An entry must lie wholly
// inside one: 172.16.0.0/8 starts in a private range but masks to 172.0.0.0/8.
var nonPublicProxyRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

var errTrustedProxyTooBroad = fmt.Errorf(
	"prefix is too broad; list the proxy's own address or network (a public range may be at most an IPv4 /%d or an IPv6 /%d; a private, loopback, CGNAT or link-local range no wider than the range itself)",
	minTrustedProxyIPv4PrefixBits,
	minTrustedProxyIPv6PrefixBits,
)

func withinNonPublicRange(prefix netip.Prefix) bool {
	for _, allowed := range nonPublicProxyRanges {
		if prefix.Bits() >= allowed.Bits() && allowed.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

// ParseTrustedProxyCIDR parses one TRUSTED_PROXY_CIDRS entry: either a CIDR
// ("10.0.0.0/24") or a bare address ("127.0.0.1"), normalized to a masked,
// zone-free prefix. An IPv4-mapped entry is unmapped, because client addresses
// are unmapped before they are matched and a mapped prefix would never match.
// It is the single parser shared by config validation and the API
// trusted-proxy matcher.
func ParseTrustedProxyCIDR(value string) (netip.Prefix, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return netip.Prefix{}, fmt.Errorf("must not be empty")
	}

	var addr netip.Addr
	var bits int
	if strings.Contains(trimmed, "/") {
		prefix, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return netip.Prefix{}, err
		}
		addr, bits = prefix.Addr(), prefix.Bits()
	} else {
		parsed, err := netip.ParseAddr(trimmed)
		if err != nil {
			return netip.Prefix{}, err
		}
		addr, bits = parsed, parsed.BitLen()
	}

	if addr.Is4In6() {
		addr, bits = addr.Unmap(), bits-96
	}
	addr = addr.WithZone("")
	prefix := netip.PrefixFrom(addr, bits).Masked()

	minBits := minTrustedProxyIPv4PrefixBits
	if addr.Is6() {
		minBits = minTrustedProxyIPv6PrefixBits
	}
	if bits < minBits && !withinNonPublicRange(prefix) {
		return netip.Prefix{}, errTrustedProxyTooBroad
	}

	return prefix, nil
}

// ParseAllowedHost normalizes one ALLOWED_HOSTS entry, or a request's Host
// with its port already stripped: lowercased, one trailing dot dropped. Only
// DNS-name characters pass, so a scheme, port, path or wildcard is refused
// rather than silently never matching, and non-ASCII is refused rather than
// case-folded onto an ASCII name. It is the single parser shared by config
// validation and the API host check.
func ParseAllowedHost(value string) (string, error) {
	// ASCII-only trim and check before lowercasing: strings.TrimSpace strips
	// U+00A0 and strings.ToLower folds U+212A onto 'k'.
	host := strings.TrimSuffix(strings.Trim(value, " \t\r\n"), ".")
	if host == "" {
		return "", fmt.Errorf("must be a host name")
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" {
			return "", fmt.Errorf("must not contain an empty label")
		}
		for i := range len(label) {
			if !isHostNameByte(label[i]) {
				return "", fmt.Errorf("must be a bare host name (letters, digits, '-', '_', '.') without scheme, port, path or wildcard")
			}
		}
	}
	return strings.ToLower(host), nil
}

// ParseAllowedHostEntry parses one ALLOWED_HOSTS entry: a bare host name
// (any port is accepted for it) or `name:port` (only that port is accepted).
// The returned key is the normalized name, with ":port" appended when the
// entry carries one; a port is 1-65535 without padding or a sign. An IPv6
// address stands in brackets in the key, and has to in the entry when a port
// follows. It is the parser shared by config validation and the API host check.
func ParseAllowedHostEntry(value string) (string, error) {
	entry := strings.Trim(value, " \t\r\n")
	parsed, rest, err := cutIPv6Host(entry)
	port, hasPort := strings.CutPrefix(rest, ":")
	if err != nil {
		var name string
		name, port, hasPort = strings.Cut(entry, ":")
		if parsed, err = ParseAllowedHost(name); err != nil {
			return "", err
		}
	} else if rest != "" && !hasPort {
		return "", fmt.Errorf("only a port may follow an IPv6 address")
	}
	if !hasPort {
		return parsed, nil
	}
	if !CanonicalPort(port) {
		return "", fmt.Errorf("port must be a number from 1 to 65535 without padding")
	}
	if port == "80" || port == "443" {
		// Browsers omit a default port from Host, so such an entry would match
		// none of their requests; the bare name admits every port.
		return "", fmt.Errorf("a default port (80, 443) is never sent in Host; list the bare name")
	}
	return parsed + ":" + port, nil
}

// cutIPv6Host splits an entry that begins with an IPv6 address into the address
// in brackets and what follows it.
func cutIPv6Host(entry string) (host, rest string, err error) {
	address := entry
	closed := true
	if inner, ok := strings.CutPrefix(entry, "["); ok {
		address, rest, closed = strings.Cut(inner, "]")
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || !closed || !ip.Is6() || ip.Zone() != "" {
		return "", "", fmt.Errorf("must be an IPv6 address")
	}
	return "[" + ip.String() + "]", rest, nil
}

// CanonicalPort reports a decimal port 1-65535 written without a sign or
// leading zero.
func CanonicalPort(port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == port
}

func isHostNameByte(b byte) bool {
	lower := b | 0x20
	return lower >= 'a' && lower <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_'
}
