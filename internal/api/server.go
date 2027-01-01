package api

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ovumcy/ovumcy-sync-community/internal/config"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/opaque"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

type Server struct {
	auth                *services.AuthService
	sync                *services.SyncService
	managedBridge       *services.ManagedBridgeService
	totp                *services.TOTPService
	managedBridgeToken  string
	metrics             *Metrics
	metricsBearerToken  string
	authLimiter         *security.RateLimiter
	syncLimiter         *security.RateLimiter
	sessionReadLimiter  *security.RateLimiter
	sessionIssueLimiter *security.RateLimiter
	// registerFailLimiter counts, per client address over registerFailureWindow,
	// the registrations refused because the login was taken.
	registerFailLimiter *security.RateLimiter
	// loginEmptiedLimiter lets a right recovery code empty the bucket of the
	// account's login once per window of authLimiter. Its key is the account id.
	loginEmptiedLimiter *security.RateLimiter
	startCharges        startCharges
	allowedOrigins      map[string]struct{}
	allowedHosts        map[string]struct{}
	serverNames         map[opaque.ServerName]struct{}
	registrationOff     bool
	trustedProxyCIDRs   []netip.Prefix
	maxBlobRequestBytes int64
	blobSlots           chan struct{}
	blobAccounts        sync.Map // account IDs with a blob transfer holding or awaiting a slot
	blobSlotWait        time.Duration
	blobBusyRetryAfter  int64
	chainSlot           chan struct{} // one state write large enough for a whole chain, on top of its blob slot
	readinessCheck      func(context.Context) error
	hstsValue           string
	logger              *slog.Logger
	logClientIP         bool
	mux                 *http.ServeMux
}

type ServerOptions struct {
	ManagedBridgeToken  string
	MetricsEnabled      bool
	MetricsBearerToken  string
	AllowedOrigins      []string
	AllowedHosts        []string
	AuthRateLimitCount  int
	AuthRateLimitWindow time.Duration
	// SyncRateLimitCount/Window meter the sync routes and, ×30, the read-state
	// routes. Zero falls back to the auth values.
	SyncRateLimitCount  int
	SyncRateLimitWindow time.Duration
	MaxBlobBytes        int
	ReadinessCheck      func(context.Context) error
	TrustedProxyCIDRs   []string
	// RegistrationDisabled is the inverse of REGISTRATION_ENABLED so the zero
	// value keeps registration open, as the config default does.
	RegistrationDisabled bool
	// BlobSlotWait bounds a blob transfer's wait for a slot; zero means
	// defaultBlobSlotWait. BlobSlotWaitFor derives it from the HTTP timeouts.
	BlobSlotWait time.Duration
	// HSTSMaxAge, in seconds, adds Strict-Transport-Security to every response;
	// zero sends none. Config refuses it unless TLS is served or stated upstream.
	HSTSMaxAge int
	// Logger receives the security event entries and the recovered-panic
	// entry; nil means the process default logger.
	Logger *slog.Logger
	// LogClientIP adds the client address, as the rate limiter resolves it, to
	// each security event entry. Off by default.
	LogClientIP bool
}

func NewServer(
	auth *services.AuthService,
	sync *services.SyncService,
	managedBridge *services.ManagedBridgeService,
	totp *services.TOTPService,
	options ServerOptions,
) http.Handler {
	originSet := make(map[string]struct{}, len(options.AllowedOrigins))
	for _, origin := range options.AllowedOrigins {
		trimmed := strings.TrimSpace(origin)
		if trimmed == "" {
			continue
		}
		originSet[trimmed] = struct{}{}
	}

	var metrics *Metrics
	if options.MetricsEnabled {
		metrics = NewMetrics()
	}

	syncCount, syncWindow := options.SyncRateLimitCount, options.SyncRateLimitWindow
	if syncCount == 0 {
		syncCount = options.AuthRateLimitCount
	}
	if syncWindow == 0 {
		syncWindow = options.AuthRateLimitWindow
	}

	server := &Server{
		auth:                auth,
		sync:                sync,
		managedBridge:       managedBridge,
		totp:                totp,
		managedBridgeToken:  strings.TrimSpace(options.ManagedBridgeToken),
		metrics:             metrics,
		metricsBearerToken:  strings.TrimSpace(options.MetricsBearerToken),
		authLimiter:         security.NewRateLimiter(options.AuthRateLimitCount, options.AuthRateLimitWindow),
		syncLimiter:         security.NewRateLimiter(syncCount, syncWindow),
		sessionReadLimiter:  security.NewRateLimiter(sessionReadRateLimitCount(syncCount), syncWindow),
		sessionIssueLimiter: security.NewRateLimiter(sessionIssueRateLimitCount(options.AuthRateLimitCount), options.AuthRateLimitWindow),
		registerFailLimiter: security.NewRateLimiter(registerFailureRateLimitCount(options.AuthRateLimitCount), registerFailureWindow),
		loginEmptiedLimiter: security.NewRateLimiter(1, options.AuthRateLimitWindow),
		allowedOrigins:      originSet,
		allowedHosts:        parseAllowedHosts(options.AllowedHosts),
		serverNames:         parseServerNames(options.AllowedHosts),
		registrationOff:     options.RegistrationDisabled,
		trustedProxyCIDRs:   parseTrustedProxyCIDRs(options.TrustedProxyCIDRs),
		maxBlobRequestBytes: encodedBlobRequestLimit(options.MaxBlobBytes),
		blobSlots:           make(chan struct{}, maxConcurrentBlobTransfers),
		chainSlot:           make(chan struct{}, 1),
		blobSlotWait:        cmp.Or(options.BlobSlotWait, defaultBlobSlotWait),
		blobBusyRetryAfter:  blobTransferBusyRetryAfter(syncCount, syncWindow),
		readinessCheck:      options.ReadinessCheck,
		logger:              cmp.Or(options.Logger, slog.Default()),
		logClientIP:         options.LogClientIP,
		mux:                 http.NewServeMux(),
	}
	// Wire the domain-level TOTP metrics observer onto the service. The
	// service ignores nil observers, so disabling metrics simply skips the
	// extra counters.
	if totp != nil && metrics != nil {
		totp.AttachMetricsObserver(metrics)
	}
	// The per-account session-issue budget runs inside the service, after the
	// password (or TOTP challenge) verified and before the session insert.
	if auth != nil {
		auth.SetSessionIssueGate(server.sessionIssuePeek, server.sessionIssueGate)
		auth.SetDeviceLoginGate(server.deviceLoginGate)
	}
	if options.HSTSMaxAge > 0 {
		server.hstsValue = "max-age=" + strconv.Itoa(options.HSTSMaxAge)
	}
	server.routes()
	return server
}

// routes registers the full HTTP surface. Every route that can spend server
// resources on a caller's behalf passes a rate limiter inside its handler; the
// exemptions below are deliberate and are the operator-monitoring surface:
//
//   - GET /healthz, GET /readyz — the container HEALTHCHECK polls readiness on
//     a fixed interval, and an uptime monitor or load balancer polls liveness on
//     its own. Throttling either turns routine monitoring into a reported
//     outage: the probe would answer 429, the runtime would mark the container
//     unhealthy, and an orchestrator acting on health would restart or
//     depool a server that was serving correctly. Both handlers are also the
//     cheapest on the surface — a constant, and two small statements against an
//     already-open database — so there is nothing to conserve by limiting them.
//   - GET /metrics — a scrape endpoint, off unless METRICS_ENABLED, and polled
//     on the collector's interval for the same reason. It is reachable only
//     from wherever the operator exposes it, and gated by METRICS_BEARER_TOKEN
//     when set.
//   - POST /managed/session, DELETE /managed/accounts/{account_id},
//     POST /managed/accounts/{account_id}/premium,
//     POST /managed/accounts/{account_id}/sessions/revoke,
//     POST /managed/accounts/{account_id}/state-permission,
//     PUT /managed/accounts/{account_id}/recovery-key — the machine-to-machine
//     bridge, disabled unless MANAGED_BRIDGE_TOKEN is set (503 otherwise) and
//     unreachable without that operator-held secret. Its one legitimate caller
//     is a first-party service on a single address that may reconcile in
//     bursts, so a per-IP ceiling would throttle the operator's own control
//     plane while doing nothing an attacker without the token could trip.
func (s *Server) routes() {
	s.handleRoute("GET /healthz", "healthz", http.HandlerFunc(s.handleHealth))
	s.handleRoute("GET /readyz", "readyz", http.HandlerFunc(s.handleReady))
	s.handleRoute("GET /metrics", "", http.HandlerFunc(s.handleMetrics))
	s.handleRoute("POST /auth/register", "auth_register", http.HandlerFunc(s.handleRegister))
	s.handleRoute("POST /auth/login", "auth_login", http.HandlerFunc(s.handleLogin))
	s.handleRoute("POST /auth/opaque/register", "auth_opaque_register", http.HandlerFunc(s.handleOpaqueRegister))
	s.handleRoute("POST /auth/opaque/start", "auth_opaque_start", http.HandlerFunc(s.handleOpaqueStart))
	s.handleRoute("POST /auth/change-password", "auth_change_password", s.withAuth(s.handleChangePassword))
	s.handleRoute("POST /auth/forgot-password", "auth_forgot_password", http.HandlerFunc(s.handleForgotPassword))
	s.handleRoute("POST /auth/reset-password", "auth_reset_password", http.HandlerFunc(s.handleResetPassword))
	s.handleRoute("POST /auth/recovery-code/regenerate", "auth_recovery_code_regenerate", s.withAuth(s.handleRegenerateRecoveryCode))
	s.handleRoute("POST /auth/totp/enroll", "auth_totp_enroll", s.withAuth(s.handleTOTPEnroll))
	s.handleRoute("POST /auth/totp/verify", "auth_totp_verify", s.withAuth(s.handleTOTPVerifyEnrollment))
	s.handleRoute("POST /auth/totp/disable", "auth_totp_disable", s.withAuth(s.handleTOTPDisable))
	s.handleRoute("POST /auth/totp/challenge", "auth_totp_challenge", http.HandlerFunc(s.handleTOTPChallenge))
	s.handleRoute("GET /auth/session", "auth_session", s.withAuth(s.handleCurrentSession))
	s.handleRoute("DELETE /auth/session", "auth_logout", http.HandlerFunc(s.handleLogout))
	s.handleRoute("DELETE /account", "account_delete", s.withAuth(s.handleDeleteAccount))
	s.handleRoute("GET /account/pending-reset", "account_pending_reset_get", s.withAuth(s.handleGetPendingPasswordReset))
	s.handleRoute("DELETE /account/pending-reset", "account_pending_reset_cancel", s.withAuth(s.handleCancelPendingPasswordReset))
	s.handleRoute("POST /managed/session", "managed_session", s.withManagedBridge(s.handleManagedSession))
	s.handleRoute("DELETE /managed/accounts/{account_id}", "managed_account_purge", s.withManagedBridge(s.handleManagedAccountPurge))
	s.handleRoute("POST /managed/accounts/{account_id}/premium", "managed_account_premium", s.withManagedBridge(s.handleManagedAccountPremium))
	s.handleRoute("POST /managed/accounts/{account_id}/sessions/revoke", "managed_account_sessions_revoke", s.withManagedBridge(s.handleManagedAccountSessionsRevoke))
	s.handleRoute("PUT /managed/accounts/{account_id}/recovery-key", "managed_account_recovery_key", s.withManagedBridge(s.handleManagedAccountRecoveryKey))
	s.handleRoute("POST /managed/accounts/{account_id}/state-permission", "managed_account_state_permission", s.withManagedBridge(s.handleManagedStatePermission))
	s.handleRoute("GET /sync/capabilities", "sync_capabilities", s.withAuth(s.handleCapabilities))
	s.handleRoute("POST /sync/devices", "sync_devices", s.withAuth(s.requireSyncEnabled(s.allowSyncRequestForAccount, s.handleAttachDevice)))
	s.handleRoute("GET /sync/devices", "sync_devices_list", s.withAuth(s.requireSyncEnabled(s.allowSessionReadRequestForAccount, s.handleListDevices)))
	s.handleRoute("DELETE /sync/devices/{device_id}", "sync_devices_remove", s.withAuth(s.requireSyncEnabled(s.allowRemoveDeviceRequestForAccount, s.handleRemoveDevice)))
	s.handleRoute("GET /sync/recovery-key", "sync_recovery_key_get", s.withAuth(s.requireSyncEnabled(s.allowSyncRequestForAccount, s.handleGetRecoveryKey)))
	s.handleRoute("PUT /sync/recovery-key", "sync_recovery_key_put", s.withAuth(s.requireSyncEnabled(s.allowSyncRequestForAccount, s.handlePutRecoveryKey)))
	s.handleRoute("GET /sync/registry", "sync_registry_get", s.withAuth(s.requireSyncEnabled(s.allowSyncRequestForAccount, s.handleGetRegistry)))
	s.handleRoute("GET /sync/registry/delivery", "sync_registry_delivery_get", s.withAuth(s.requireSyncEnabled(s.allowSyncRequestForAccount, s.handleGetEpochDelivery)))
	s.handleRoute("GET /sync/header-log", "sync_header_log_get", s.withAuth(s.requireSyncEnabled(s.allowSyncRequestForAccount, s.handleGetHeaderLog)))
	s.handleRoute("GET /sync/recovery-package", "sync_recovery_package_get", s.withAuth(s.requireSyncEnabled(s.allowSyncRequestForAccount, s.handleGetRecoveryPackageV2)))
	s.handleRoute("GET /sync/blob", "sync_blob_get", s.withAuth(s.requireSyncEnabled(s.allowSyncRequestForAccount, s.handleGetBlob)))
	s.handleRoute("PUT /sync/blob", "sync_blob_put", s.withAuth(s.requireSyncEnabled(s.allowSyncRequestForAccount, s.handlePutBlob)))
	s.handleRoute("POST /sync/state", "sync_state_post", s.withAuth(s.requireSyncEnabled(s.allowSyncRequestForAccount, s.handlePostState)))
	s.handleRoute("PUT /sync/rekey", "sync_rekey_put", s.withAuth(s.requireSyncEnabled(s.allowSyncRequestForAccount, s.handlePutRekey)))
}

func (s *Server) handleRoute(pattern string, metricsRoute string, handler http.Handler) {
	if s.metrics != nil && metricsRoute != "" {
		handler = s.metrics.Instrument(metricsRoute, handler)
	}

	s.mux.Handle(pattern, handler)
}

func (s *Server) ServeHTTP(rawWriter http.ResponseWriter, request *http.Request) {
	audit := &auditWriter{ResponseWriter: rawWriter}
	var writer http.ResponseWriter = audit
	// request is reassigned below; the entry reads the final value, which
	// carries the matched route pattern.
	defer func() { s.logSecurityEvent(audit, request) }()

	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	writer.Header().Set("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()")
	writer.Header().Set("Referrer-Policy", "no-referrer")
	writer.Header().Set("X-Frame-Options", "DENY")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	if s.hstsValue != "" {
		writer.Header().Set("Strict-Transport-Security", s.hstsValue)
	}

	// A page on a domain rebound to this server's address sends same-origin
	// fetches with no Origin, which the gates below let through; only the Host
	// still names the attacker's domain.
	if !s.hostAllowed(request.Host) {
		writeError(writer, http.StatusForbidden, "host_not_allowed")
		return
	}

	// Ahead of every limiter, for every method: a cross-site page can send a
	// body-less POST in no-cors mode, which needs no preflight and passes the
	// content-type gate below, and it must not spend the victim's per-IP
	// buckets. Native clients send no Origin.
	if origin := request.Header.Get("Origin"); origin != "" {
		writer.Header().Add("Vary", "Origin")
		if _, ok := s.allowedOrigins[origin]; !ok {
			writeError(writer, http.StatusForbidden, "origin_not_allowed")
			return
		}
		writer.Header().Set("Access-Control-Allow-Origin", origin)
		writer.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, "+proofHeader)
		writer.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		writer.Header().Set("Access-Control-Expose-Headers", "Retry-After")
	} else if isCrossSiteFetch(request) && !isOperatorProbePath(request.URL.Path) {
		// A cross-site no-cors GET (an <img> or <script> tag) carries no
		// Origin; its fetch metadata still names it, and it must not spend the
		// victim's session-lookup bucket either.
		writeError(writer, http.StatusForbidden, "origin_not_allowed")
		return
	}

	if request.Method == http.MethodOptions {
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	// Ahead of every limiter: a cross-site page can send a text/plain body
	// without a CORS preflight, and it must not spend the victim's per-IP
	// buckets. A JSON content type forces the preflight the origin allowlist
	// refuses.
	// The type is checked first so a JSON request is never peeked: the peek
	// would wait on the client ahead of the limiters.
	// A bridge route also refuses an explicit non-JSON type, an empty header
	// value included, on an empty body: a bodiless revoke still deletes, and
	// only managed calls the bridge.
	_, typeDeclared := request.Header["Content-Type"]
	if !isJSONMediaType(request.Header.Get("Content-Type")) &&
		((typeDeclared && strings.HasPrefix(request.URL.Path, "/managed/")) || requestHasBody(request)) {
		// The mux has not run yet, so the entry's route is looked up here.
		_, request.Pattern = s.mux.Handler(request)
		writeError(writer, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	ctx := services.WithClientKey(request.Context(), s.clientIPForRateLimit(request))
	ctx = services.WithSessionsEndedObserver(ctx, func(ended models.SessionsEnded) {
		audit.state.sessionsEnded = append(audit.state.sessionsEnded, ended)
	})
	request = request.WithContext(ctx)
	serveWithPanicRecovery(s.logger, writer, request, s.mux)
}

// hostAllowed reports a Host the server answers for. With no allowlist every
// Host passes. An IP literal or localhost always passes: DNS rebinding needs a
// name the attacker controls, and the container healthcheck probes loopback.
func (s *Server) hostAllowed(hostHeader string) bool {
	if s.allowedHosts == nil {
		return true
	}
	host := hostHeader
	port := ""
	if name, p, err := net.SplitHostPort(host); err == nil {
		host, port = name, p
	} else if inner, ok := strings.CutPrefix(host, "["); ok {
		host = strings.TrimSuffix(inner, "]")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	// Brackets belong to an IPv6 literal only.
	if strings.HasPrefix(hostHeader, "[") {
		return false
	}
	name, err := config.ParseAllowedHost(host)
	if err != nil {
		return false
	}
	if name == "localhost" {
		return true
	}
	// A bare entry admits the name on any port; a "name:port" entry only that
	// port, written as the client sent it (a default port is not sent).
	if _, ok := s.allowedHosts[name]; ok {
		return true
	}
	if port != "" {
		_, ok := s.allowedHosts[name+":"+port]
		return ok
	}
	return false
}

// parseAllowedHosts returns nil (no check) only for an empty list: a list
// whose entries all fail to parse refuses every name rather than none.
func parseAllowedHosts(values []string) map[string]struct{} {
	if len(values) == 0 {
		return nil
	}
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		// Validated by config.Validate at startup, as for the proxy CIDRs.
		if key, err := config.ParseAllowedHostEntry(value); err == nil {
			result[key] = struct{}{}
		}
	}
	return result
}

func isCrossSiteFetch(request *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(request.Header.Get("Sec-Fetch-Site"))) {
	case "cross-site", "same-site":
		return true
	}
	return false
}

// isOperatorProbePath names the monitoring routes an operator may open from a
// link or embed in a status page on another site.
func isOperatorProbePath(path string) bool {
	switch path {
	case "/healthz", "/readyz", "/metrics":
		return true
	}
	return false
}

// requestHasBody reports a request that carries a body; one that carries none
// may omit Content-Type. An unknown (chunked) length is read one byte, so a
// zero-byte chunked body counts as no body. That read consumes the byte: call
// it only for a request that is refused when it returns true.
func requestHasBody(request *http.Request) bool {
	if request.ContentLength == 0 || request.Body == nil || request.Body == http.NoBody {
		return false
	}
	if request.ContentLength > 0 {
		return true
	}
	var probe [1]byte
	if _, err := io.ReadFull(request.Body, probe[:]); errors.Is(err, io.EOF) {
		request.Body = http.NoBody
		request.ContentLength = 0
		return false
	}
	return true
}

func isJSONMediaType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && mediaType == "application/json"
}

// recoveryWriter tracks whether a response has begun so the panic recovery only
// writes a 500 when the handler has not already started writing.
type recoveryWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *recoveryWriter) WriteHeader(code int) {
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *recoveryWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

// Unwrap lets the audit note helpers reach the writer underneath.
func (w *recoveryWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// serveWithPanicRecovery runs next and converts a handler panic into a clean
// 500 instead of net/http's default (which drops the connection and logs an
// unbounded stack trace to stderr). The recovery log line is deliberately
// secret-free — method, route pattern, the panic value's shape, and the
// stack, never the path, body, headers, query, or the panic value itself — so
// it stays inside
// the zero-knowledge no-secret-in-logs contract.
func serveWithPanicRecovery(logger *slog.Logger, writer http.ResponseWriter, request *http.Request, next http.Handler) {
	rw := &recoveryWriter{ResponseWriter: writer}
	defer func() {
		if rec := recover(); rec != nil {
			// One JSON entry: the stack is a field, its line breaks escaped.
			// It is built from the binary's own symbol table and argument
			// words, so it carries no request-derived text and needs no
			// sanitizing.
			logger.LogAttrs(request.Context(), slog.LevelError, "recovered_panic",
				slog.String("method", sanitizeLogValue(request.Method)),
				// The registered route pattern, never the request path: a path
				// is caller-chosen text and can hold account or device ids.
				slog.String("route", routeKey(request.Pattern)),
				slog.String("panic_type", fmt.Sprintf("%T", rec)),
				slog.Int("panic_len", len(fmt.Sprintf("%v", rec))),
				slog.String("stack", string(debug.Stack())),
			)
			if audit := auditOf(rw); audit != nil {
				audit.state.errorClass = fmt.Sprintf("panic:%T", rec)
			}
			if !rw.wrote {
				writeError(rw, http.StatusInternalServerError, "internal_error")
			}
		}
	}()

	next.ServeHTTP(rw, request)
}

// panicValueSummary describes a recovered panic value by its dynamic type and
// the size of its rendering, and never renders the value.
//
// A panic value is request-reachable: a handler that panics mid-request
// routinely carries request-derived text in it — a wrapped error built from a
// header, a login, a decoded blob field — and interpolating it would put that
// text in the log, which SECURITY.md forbids. Truncating it would not help
// either: a short secret survives any bound intact.
//
// So the value contributes only what cannot encode its own content. The type
// name is a compile-time identifier and the length is a count, matching how
// the sweep loops report untrusted rows (counts and ids, never contents); the
// stack trace logged beside this is what a panic actually needs to be
// debugged from.
func panicValueSummary(rec any) string {
	return fmt.Sprintf("panic_type=%T panic_len=%d", rec, len(fmt.Sprintf("%v", rec)))
}

// sanitizeLogValue strips every character a request-derived value (method,
// path) could steer a log reader with, before it reaches a log call: the C0
// range below 0x20, which includes CR and LF, 0x7F (DEL), the C1 range
// 0x80-0x9F, the Unicode format category (Cf), and the line and paragraph
// separators U+2028/U+2029 (Zl, Zp), which JSON and JavaScript log viewers
// break lines on just like LF.
//
// Line breaks are the classic case — they let a caller forge or split entries
// in the log file (CWE-117 log injection). The rest does the same damage one
// consumer later: an operator reads these logs in a terminal, and 0x1B opens
// an ANSI escape sequence, so a path carrying \x1b[2K or \x1b[31m erases or
// recolours the text around it on screen. That is the same forgery, executed
// by the terminal instead of by a log parser.
//
// Decision (2026-07-28): the C1 range and Cf go with them. A path arrives
// percent-decoded, so %C2%9B reaches this function as U+009B — the
// single-character form of CSI, which a terminal decoding the log as UTF-8
// acts on exactly like \x1b[, reopening the escape route the C0 strip closed.
// Cf carries the bidirectional overrides (U+202E and family): they execute
// nothing, but they reorder how the rest of the entry is displayed, so a
// crafted path can make a log line read as a different request than the one
// that was served. Both fall under the same rule as the C0 range: none of it
// is legitimate here — an HTTP method is a token and a path is text, so
// neither can hold one of these without the caller having put it there
// deliberately.
//
// What deliberately stays: every printable rune, including non-ASCII text and
// homoglyphs. Dropping those would mangle legitimate paths, and they mislead
// only a reader who was going to be misled by an ordinary lookalike string
// anyway.
func sanitizeLogValue(value string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x20, r == 0x7F:
			return -1
		case r >= 0x80 && r <= 0x9F:
			return -1
		case unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			return -1
		default:
			return r
		}
	}, value)
}

func (s *Server) handleHealth(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReady(writer http.ResponseWriter, request *http.Request) {
	if s.readinessCheck != nil {
		if err := s.readinessCheck(request.Context()); err != nil {
			writeError(writer, http.StatusServiceUnavailable, "not_ready")
			return
		}
	}

	writeJSON(writer, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleMetrics(writer http.ResponseWriter, request *http.Request) {
	if s.metrics == nil {
		writeError(writer, http.StatusNotFound, "not_found")
		return
	}

	if s.metricsBearerToken != "" {
		token := bearerTokenFromRequest(request)
		presented := sha256.Sum256([]byte(token))
		configured := sha256.Sum256([]byte(s.metricsBearerToken))
		if token == "" || subtle.ConstantTimeCompare(presented[:], configured[:]) != 1 {
			noteAuditGateRefused(writer, auditGateMetrics)
			writeError(writer, http.StatusUnauthorized, "unauthorized")
			return
		}
	}

	s.metrics.Handler().ServeHTTP(writer, request)
}

func (s *Server) handleRegister(writer http.ResponseWriter, request *http.Request) {
	// Refused before the limiter and the body: a closed server spends no
	// bcrypt and no rate-limit slot on the request.
	if s.registrationOff {
		writeError(writer, http.StatusForbidden, "registration_disabled")
		return
	}
	if !s.allowAuthRequest(writer, request) {
		return
	}

	// A taken login answers registration_failed, which is how a login's
	// existence shows. Logins are self-chosen, so the answer stays; what is
	// capped is how many of them one client address can collect over a long
	// window. The slot is reserved up front and kept only by a taken-login
	// refusal, so successful and malformed registrations never spend it.
	failureSlot, ok := reserveUnderLimiter(
		s.registerFailLimiter,
		writer,
		registerFailureKeyPrefix+s.clientIPForRateLimit(request),
	)
	if !ok {
		return
	}
	keepFailureSlot := false
	defer func() {
		if !keepFailureSlot {
			s.registerFailLimiter.Refund(failureSlot)
		}
	}()

	var payload registerRequest
	if !decodeJSON(writer, request, &payload, 4<<10) {
		return
	}

	var result services.AuthResult
	var err error
	withRecord := payload.Ticket != "" || payload.RegistrationRecord != ""
	switch {
	case withRecord && payload.Password != "":
		err = services.ErrInvalidRegistrationInput
	case withRecord:
		result, err = s.auth.RegisterWithRecord(request.Context(), payload.Login, payload.Ticket, payload.RegistrationRecord)
	default:
		result, err = s.auth.Register(request.Context(), payload.Login, payload.Password)
	}
	if err != nil {
		switch {
		case errors.Is(err, services.ErrProofExpired):
			writeError(writer, http.StatusConflict, "proof_expired")
		case errors.Is(err, services.ErrInvalidRegistrationInput), errors.Is(err, services.ErrProofMalformed):
			writeError(writer, http.StatusBadRequest, "invalid_registration_input")
		case errors.Is(err, services.ErrRegistrationFailed):
			keepFailureSlot = true
			writeError(writer, http.StatusBadRequest, "registration_failed")
		case errors.Is(err, services.ErrAccountLimitReached):
			writeError(writer, http.StatusForbidden, "account_limit_reached")
		default:
			internalError(writer, err)
		}
		return
	}

	if withRecord {
		s.startCharges.take(payload.Ticket).name()
	}
	noteAuditAccount(writer, result.AccountID)
	writeJSON(writer, http.StatusCreated, result)
}

func (s *Server) handleLogin(writer http.ResponseWriter, request *http.Request) {
	if len(request.Header.Values(proofHeader)) > 0 {
		s.handleLoginWithProof(writer, request)
		return
	}

	// The per-IP slot is refunded on every password success, a TOTP
	// challenge included: at the credential budget, sign-ins behind one
	// address must not lock each other out; only failures stay charged.
	// Challenge minting stays metered by the identifier slot below.
	ipSlot, ok := reserveUnderLimiter(s.authLimiter, writer, s.loginAddressKey(request))
	if !ok {
		return
	}

	var payload loginRequest
	if !decodeJSON(writer, request, &payload, 4<<10) {
		return
	}

	// Only failures stay charged: a login that issues a session refunds its
	// slot. A password success that stops at a TOTP challenge stays charged, so
	// a stolen password cannot mint challenges past the ceiling. On the device
	// path the login succeeds only when the password is right AND the device is
	// attached to the account; any other outcome is the ordinary wrong
	// credential answer, so a device id that matches nothing confirms no
	// password. The per-account session-issue budget still applies.
	budget, ok := s.reserveLogin(writer, payload.Login, payload.DeviceID)
	if !ok {
		return
	}

	result, err := s.auth.LoginFromDevice(withPendingResetAudit(writer, request), payload.Login, payload.Password, budget.deviceID)
	if err != nil {
		writeLoginError(writer, err)
		return
	}
	s.authLimiter.Refund(ipSlot)
	if result.TOTPChallenge == nil {
		s.authLimiter.Refund(budget.charged())
	}
	writeLoginResult(writer, result)
}

func writeLoginError(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, services.ErrInvalidCredentials):
		writeError(writer, http.StatusUnauthorized, "invalid_credentials")
	case errors.Is(err, services.ErrTOTPNotConfigured):
		// An enrolled 2FA account on a server whose field encryption key is
		// no longer configured: fail closed instead of issuing a
		// password-only session. Mirrors the 503 the TOTP endpoints return.
		writeError(writer, http.StatusServiceUnavailable, "totp_not_configured")
	default:
		internalError(writer, err)
	}
}

func writeLoginResult(writer http.ResponseWriter, result services.AuthResult) {
	noteAuditAccount(writer, result.AccountID)
	if result.TOTPChallenge != nil {
		noteAuditOutcome(writer, "totp_challenge_issued")
	}
	writeJSON(writer, http.StatusOK, result)
}

func (s *Server) handleChangePassword(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	if !s.allowAuthRequestForAccount(writer, request, account.ID) {
		return
	}

	var payload changePasswordRequest
	stepUp, ok := s.readStepUp(writer, request, account, opaque.ChangePassword, "", &payload, &payload.CurrentPassword, 4<<10)
	if !ok {
		return
	}
	stepUp.TOTPCode = payload.Code
	// A record comes with a proof and takes the place of the new password.
	withRecord := stepUp.Proof != nil
	if withRecord != (payload.RegistrationRecord != "") || (withRecord && payload.NewPassword != "") {
		writeError(writer, http.StatusBadRequest, "invalid_proof")
		return
	}

	stepUpSlot, ok := s.allowStepUpAttempt(writer, account.ID, stepUp)
	if !ok {
		return
	}
	var recoveryCode string
	var err error
	if withRecord {
		recoveryCode, err = s.auth.ChangePasswordWithRecord(request.Context(), account.ID, stepUp, payload.RegistrationRecord)
	} else {
		recoveryCode, err = s.auth.ChangePassword(
			request.Context(),
			account.ID,
			stepUp.SessionTokenHash,
			stepUp.CurrentPassword,
			payload.NewPassword,
			stepUp.TOTPCode,
		)
	}
	s.settleStepUpAttempt(stepUpSlot, err)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrNewPasswordMustDiffer):
			writeError(writer, http.StatusBadRequest, "new_password_must_differ")
		case errors.Is(err, services.ErrWeakNewPassword):
			writeError(writer, http.StatusBadRequest, "weak_new_password")
		default:
			mapTOTPError(writer, err)
		}
		return
	}

	writeJSON(writer, http.StatusOK, map[string]string{"status": "password_changed", "recovery_code": recoveryCode})
}

func (s *Server) handleForgotPassword(writer http.ResponseWriter, request *http.Request) {
	if !s.allowAuthRequest(writer, request) {
		return
	}

	var payload forgotPasswordRequest
	if !decodeJSON(writer, request, &payload, 4<<10) {
		return
	}

	result, err := s.auth.ForgotPassword(withPendingResetAudit(writer, request), payload.Login, payload.RecoveryCode)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidRecoveryCredentials):
			writeError(writer, http.StatusUnauthorized, "invalid_recovery_credentials")
		default:
			internalError(writer, err)
		}
		return
	}
	// The recovery code is the account's catch-all credential, so whoever
	// proves it is the owner: the login lockout an attacker built up against
	// this identifier no longer stands between them and the reset login. Once
	// per window: past that the login's budget holds for them as well.
	if s.loginEmptiedLimiter.Allow(result.AccountID) {
		s.clearLoginIdentifier(payload.Login)
	}
	noteAuditAccount(writer, result.AccountID)

	writeJSON(writer, http.StatusOK, result)
}

func (s *Server) handleResetPassword(writer http.ResponseWriter, request *http.Request) {
	if !s.allowAuthRequest(writer, request) {
		return
	}

	var payload resetPasswordRequest
	if !decodeJSON(writer, request, &payload, 4<<10) {
		return
	}

	var result services.PasswordResetResult
	var err error
	withRecord := payload.Ticket != "" || payload.RegistrationRecord != ""
	switch {
	case withRecord && payload.NewPassword != "":
		err = services.ErrInvalidRegistrationInput
	case withRecord:
		result, err = s.auth.ResetPasswordWithRecord(request.Context(), payload.ResetToken, payload.Ticket, payload.RegistrationRecord, payload.Code)
	default:
		result, err = s.auth.ResetPasswordWithTOTP(request.Context(), payload.ResetToken, payload.NewPassword, payload.Code)
	}
	if err != nil {
		noteAuditAccount(writer, result.AccountID)
		switch {
		case errors.Is(err, services.ErrInvalidRegistrationInput), errors.Is(err, services.ErrProofMalformed):
			writeError(writer, http.StatusBadRequest, "invalid_registration_input")
		case errors.Is(err, services.ErrInvalidResetToken):
			writeError(writer, http.StatusUnauthorized, "invalid_reset_token")
		case errors.Is(err, services.ErrWeakNewPassword):
			writeError(writer, http.StatusBadRequest, "weak_new_password")
		default:
			// The optional TOTP code: a wrong or replayed code, a spent reset
			// budget and a missing key answer the keys every code-checking
			// route answers.
			mapTOTPError(writer, err)
		}
		return
	}
	noteAuditAccount(writer, result.AccountID)
	if result.ResetState == services.PasswordResetStatePending {
		noteAuditOutcome(writer, "reset_pending")
	}

	writeJSON(writer, http.StatusOK, result)
}

// pendingPasswordResetView is the GET /account/pending-reset body: times
// only, never a hash.
type pendingPasswordResetView struct {
	Pending     bool       `json:"pending"`
	RequestedAt *time.Time `json:"requested_at,omitempty"`
	EffectiveAt *time.Time `json:"effective_at,omitempty"`
}

// handleGetPendingPasswordReset reports whether a delayed recovery-code reset
// is held for the signed-in account, and when it may take effect.
func (s *Server) handleGetPendingPasswordReset(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	if !s.allowSessionReadRequestForAccount(writer, request, account.ID) {
		return
	}
	pending, found, err := s.auth.GetPendingPasswordReset(request.Context(), account.ID)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, "internal_error")
		return
	}
	if !found {
		writeJSON(writer, http.StatusOK, pendingPasswordResetView{})
		return
	}
	writeJSON(writer, http.StatusOK, pendingPasswordResetView{
		Pending:     true,
		RequestedAt: &pending.RequestedAt,
		EffectiveAt: &pending.EffectiveAt,
	})
}

// handleCancelPendingPasswordReset cancels the held reset from any signed-in
// session of the account, rotating the recovery code and ending every
// session, this one included; the new code is shown once.
func (s *Server) handleCancelPendingPasswordReset(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	// The cancel is the owner's one defence against a held reset, so both of
	// its gates are keyed per session: a stolen bearer of the same account
	// spends only its own budget and cannot keep the owner's cancel at 429
	// until the hold applies. A wrong password still draws on the account's
	// shared step-up bucket, without that bucket gating the cancel.
	sessionKey := sessionBudgetKey(request, account.ID)
	if !allowUnderLimiter(s.authLimiter, writer, request.URL.Path+":"+sessionKey) {
		return
	}
	// The cancel returns a fresh recovery code, so it is a step-up route:
	// the same body as recovery-code regeneration.
	var payload regenerateRecoveryCodeRequest
	stepUp, ok := s.readStepUp(writer, request, account, opaque.CancelReset, "", &payload, &payload.CurrentPassword, 4<<10)
	if !ok {
		return
	}
	stepUpSlot, ok := s.allowStepUpAttempt(writer, sessionKey, stepUp)
	if !ok {
		return
	}
	recoveryCode, err := s.auth.CancelPendingPasswordReset(
		request.Context(),
		account.ID,
		stepUp,
		payload.Code,
	)
	s.settleStepUpAttempt(stepUpSlot, err)
	if errors.Is(err, services.ErrInvalidCurrentPassword) {
		_, _ = s.authLimiter.Reserve(stepUpFailureKey(account.ID))
	}
	if err != nil {
		if errors.Is(err, services.ErrNoPendingPasswordReset) {
			writeError(writer, http.StatusNotFound, "no_pending_password_reset")
			return
		}
		mapTOTPError(writer, err)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]string{
		"status":        "pending_reset_cancelled",
		"recovery_code": recoveryCode,
	})
}

func (s *Server) handleRegenerateRecoveryCode(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	if !s.allowAuthRequestForAccount(writer, request, account.ID) {
		return
	}

	var payload regenerateRecoveryCodeRequest
	stepUp, ok := s.readStepUp(writer, request, account, opaque.RecoveryCode, "", &payload, &payload.CurrentPassword, 4<<10)
	if !ok {
		return
	}

	stepUpSlot, ok := s.allowStepUpAttempt(writer, account.ID, stepUp)
	if !ok {
		return
	}
	recoveryCode, err := s.auth.RegenerateRecoveryCode(
		request.Context(),
		account.ID,
		stepUp,
		payload.Code,
	)
	s.settleStepUpAttempt(stepUpSlot, err)
	if err != nil {
		mapTOTPError(writer, err)
		return
	}

	writeJSON(writer, http.StatusOK, map[string]string{"recovery_code": recoveryCode})
}

func (s *Server) handleTOTPEnroll(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	if !s.allowAuthRequestForAccount(writer, request, account.ID) {
		return
	}
	if s.totp == nil {
		writeError(writer, http.StatusServiceUnavailable, "totp_not_configured")
		return
	}

	var payload totpEnrollRequest
	stepUp, ok := s.readStepUp(writer, request, account, opaque.TOTPEnroll, "", &payload, &payload.CurrentPassword, 4<<10)
	if !ok {
		return
	}

	stepUpSlot, ok := s.allowStepUpAttempt(writer, account.ID, stepUp)
	if !ok {
		return
	}
	result, err := s.totp.StartEnrollment(request.Context(), account.ID, stepUp)
	s.settleStepUpAttempt(stepUpSlot, err)
	if err != nil {
		mapTOTPError(writer, err)
		return
	}

	writeJSON(writer, http.StatusOK, result)
}

func (s *Server) handleTOTPVerifyEnrollment(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	if !s.allowAuthRequestForAccount(writer, request, account.ID) {
		return
	}
	if s.totp == nil {
		writeError(writer, http.StatusServiceUnavailable, "totp_not_configured")
		return
	}

	var payload totpVerifyRequest
	if !decodeJSON(writer, request, &payload, 4<<10) {
		return
	}

	currentSessionTokenHash := security.HashToken(bearerTokenFromRequest(request))

	recoveryCode, err := s.totp.CompleteEnrollment(
		request.Context(),
		account.ID,
		currentSessionTokenHash,
		payload.Code,
	)
	if err != nil {
		mapTOTPError(writer, err)
		return
	}

	writeJSON(writer, http.StatusOK, map[string]string{
		"status":        "totp_enabled",
		"recovery_code": recoveryCode,
	})
}

func (s *Server) handleTOTPDisable(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	if !s.allowAuthRequestForAccount(writer, request, account.ID) {
		return
	}
	if s.totp == nil {
		writeError(writer, http.StatusServiceUnavailable, "totp_not_configured")
		return
	}

	var payload totpDisableRequest
	stepUp, ok := s.readStepUp(writer, request, account, opaque.TOTPDisable, "", &payload, &payload.CurrentPassword, 4<<10)
	if !ok {
		return
	}

	stepUpSlot, ok := s.allowStepUpAttempt(writer, account.ID, stepUp)
	if !ok {
		return
	}
	stepUp.TOTPCode = payload.Code
	err := s.totp.Disable(request.Context(), account.ID, stepUp)
	s.settleStepUpAttempt(stepUpSlot, err)
	if err != nil {
		mapTOTPError(writer, err)
		return
	}

	writeJSON(writer, http.StatusOK, map[string]string{"status": "totp_disabled"})
}

func (s *Server) handleTOTPChallenge(writer http.ResponseWriter, request *http.Request) {
	// Limiter first: an anonymous caller must not be able to probe whether
	// TOTP is configured at an unmetered rate. A completed challenge refunds
	// the per-IP slot, so MFA sign-ins behind one address do not lock each
	// other out; code guesses stay metered by the sign-in TOTP budget.
	ipSlot, ok := reserveUnderLimiter(s.authLimiter, writer, request.URL.Path+":"+s.clientIPForRateLimit(request))
	if !ok {
		return
	}
	if s.totp == nil {
		writeError(writer, http.StatusServiceUnavailable, "totp_not_configured")
		return
	}

	var payload totpChallengeRequest
	if !decodeJSON(writer, request, &payload, 4<<10) {
		return
	}

	result, err := s.totp.VerifyChallenge(request.Context(), payload.ChallengeID, payload.Code)
	if err != nil {
		noteAuditAccount(writer, result.AccountID)
		mapTOTPError(writer, err)
		return
	}
	s.authLimiter.Refund(ipSlot)

	noteAuditAccount(writer, result.AccountID)
	writeJSON(writer, http.StatusOK, result)
}

func mapTOTPError(writer http.ResponseWriter, err error) {
	var locked *services.TOTPLockedError
	switch {
	case errors.As(err, &locked):
		// Same 429 shape as allowUnderLimiter, with Retry-After set to the
		// end of the spent TOTP budget's window.
		seconds := max(int64(math.Ceil(locked.RetryAfter.Seconds())), 1)
		writer.Header().Set("Retry-After", fmt.Sprint(seconds))
		noteAuditLimiterClass(writer, limiterClassTOTPBudget)
		writeError(writer, http.StatusTooManyRequests, "rate_limited")
	case errors.Is(err, services.ErrTOTPNotConfigured):
		writeError(writer, http.StatusServiceUnavailable, "totp_not_configured")
	case errors.Is(err, services.ErrTOTPAlreadyEnabled):
		writeError(writer, http.StatusConflict, "totp_already_enabled")
	case errors.Is(err, services.ErrTOTPNotEnabled):
		writeError(writer, http.StatusConflict, "totp_not_enabled")
	case errors.Is(err, services.ErrTOTPEnrollmentNotStarted):
		writeError(writer, http.StatusConflict, "totp_enrollment_not_started")
	case errors.Is(err, services.ErrTOTPEnrollmentDiscarded):
		writeError(writer, http.StatusConflict, "totp_enrollment_discarded")
	case errors.Is(err, services.ErrRecoveryCodeChanged):
		writeError(writer, http.StatusConflict, "recovery_code_changed")
	case errors.Is(err, services.ErrInvalidCurrentPassword),
		errors.Is(err, services.ErrCurrentPasswordMissing),
		errors.Is(err, services.ErrProofRefused):
		writeError(writer, http.StatusUnauthorized, "invalid_current_password")
	case errors.Is(err, services.ErrProofMalformed):
		writeError(writer, http.StatusBadRequest, "invalid_proof")
	case errors.Is(err, services.ErrProofExpired):
		writeError(writer, http.StatusConflict, "proof_expired")
	case errors.Is(err, services.ErrPasswordProofRequired):
		writeError(writer, http.StatusConflict, "password_proof_required")
	case errors.Is(err, services.ErrPasswordResetRequired):
		writeError(writer, http.StatusConflict, "password_reset_required")
	case errors.Is(err, services.ErrTOTPInvalidCode):
		writeError(writer, http.StatusUnauthorized, "totp_invalid_code")
	case errors.Is(err, services.ErrTOTPReplayed):
		writeError(writer, http.StatusUnauthorized, "totp_replayed")
	case errors.Is(err, services.ErrTOTPChallengeInvalid):
		writeError(writer, http.StatusUnauthorized, "totp_challenge_invalid")
	case errors.Is(err, services.ErrTOTPSecretDecrypt):
		// The stored secret does not open under the configured key (a wrong
		// FIELD_ENCRYPTION_KEY, or a swapped row): the same fail-closed 503 as
		// a missing key, not a server fault.
		writeError(writer, http.StatusServiceUnavailable, "totp_not_configured")
	case errors.Is(err, services.ErrManagedAccountDeleteViaBridge):
		// The handler refuses a managed session first; the service answers the
		// same refusal, and a 500 for it would read as a server fault.
		writeError(writer, http.StatusForbidden, "managed_account_delete_via_bridge")
	case errors.Is(err, services.ErrManagedStepUp):
		// A managed account has no password to confirm: a refusal, not a fault.
		writeError(writer, http.StatusForbidden, "managed_account_step_up")
	case errors.Is(err, services.ErrProtocol2Required):
		// A protocol 1 write on an account whose devices sign a registry.
		writeError(writer, http.StatusConflict, "protocol_2_required")
	case errors.Is(err, services.ErrTOTPSecretEncrypt):
		writeError(writer, http.StatusInternalServerError, "totp_secret_failed")
	case errors.Is(err, services.ErrUnauthorized):
		writeError(writer, http.StatusUnauthorized, "unauthorized")
	default:
		internalError(writer, err)
	}
}

// handleLogout implements DELETE /auth/session. It is registered without
// s.withAuth because it authenticates by consuming the bearer token itself, so
// no account identity exists before the revoke: the limiter here is the per-IP
// auth bucket, the same one POST /auth/totp/challenge uses for the same reason.
// Unthrottled, an anonymous caller could drive one session lookup and delete
// attempt per request with a token it invented. A real client revokes once, on
// an explicit disconnect.
func (s *Server) handleLogout(writer http.ResponseWriter, request *http.Request) {
	slot, ok := reserveUnderLimiter(s.authLimiter, writer, request.URL.Path+":"+s.clientIPForRateLimit(request))
	if !ok {
		return
	}

	revoked, err := s.auth.RevokeSession(request.Context(), bearerTokenFromRequest(request))
	if err != nil {
		if errors.Is(err, services.ErrUnauthorized) {
			noteAuditGateRefused(writer, auditGateBearer)
			writeError(writer, http.StatusUnauthorized, "unauthorized")
			return
		}
		// A store failure must not tell the client its session is gone: it
		// would drop the token while the session stays live server-side. Nor
		// is it the caller's attempt to charge.
		s.authLimiter.Refund(slot)
		internalError(writer, err)
		return
	}
	// Only a token with no session stays charged: at the credential budget a
	// shared address would otherwise run out of successful logouts.
	s.authLimiter.Refund(slot)

	noteAuditAccount(writer, revoked.AccountID)
	noteAuditSessionState(writer, revoked.DeadState)
	writeJSON(writer, http.StatusOK, map[string]string{"status": "revoked"})
}

// handleDeleteAccount implements DELETE /account: permanent, authenticated
// self-service account erasure (Google Play data-deletion compliance and
// general privacy hygiene).
//
// account is derived exclusively from the authenticated session via
// s.withAuth — there is no request field the caller can use to name a
// different account, so one session can never erase another account's data.
// The erase is not idempotent for the same bearer token: the account's
// sessions are deleted with it, so a retry after a dropped first 200 answers
// 401 unauthorized, which a client treats as "the account is gone".
//
// A managed account has no password to re-check, so a session alone would be
// enough to erase it; its deletion goes only through the bridge purge
// (DELETE /managed/accounts/{account_id}) that ovumcy-managed drives after
// its own re-authentication.
func (s *Server) handleDeleteAccount(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	if !s.allowAuthRequestForAccount(writer, request, account.ID) {
		return
	}
	if account.Mode == "managed" {
		writeError(writer, http.StatusForbidden, "managed_account_delete_via_bridge")
		return
	}

	var payload accountDeleteRequest
	stepUp, ok := s.readStepUp(writer, request, account, opaque.DeleteAccount, "", &payload, &payload.CurrentPassword, 4<<10)
	if !ok {
		return
	}
	stepUpSlot, ok := s.allowStepUpAttempt(writer, account.ID, stepUp)
	if !ok {
		return
	}
	stepUp.TOTPCode = payload.Code
	err := s.auth.DeleteAccount(request.Context(), account.ID, stepUp)
	s.settleStepUpAttempt(stepUpSlot, err)
	if err != nil {
		mapTOTPError(writer, err)
		return
	}

	writeJSON(writer, http.StatusOK, map[string]string{"status": "account_deleted"})
}

func stepUpFromRequest(request *http.Request, currentPassword string) services.StepUp {
	return services.StepUp{
		SessionTokenHash: security.HashToken(bearerTokenFromRequest(request)),
		CurrentPassword:  currentPassword,
	}
}

// sessionBudgetKey names one session of an account in the key of a bucket, so
// that no other session, a stolen one included, spends it.
func sessionBudgetKey(request *http.Request, accountID string) string {
	return accountID + ":" + stepUpFromRequest(request, "").SessionTokenHash
}

// stepUpFailureKey names the one bucket every current-password check of an
// account draws on. Each step-up route also has its own per-route bucket, so
// without this one a session holder could try AUTH_RATE_LIMIT_COUNT passwords
// per window on every step-up route; with it the account gets that many wrong
// passwords per window across all of them.
func stepUpFailureKey(accountID string) string {
	return "stepup:" + accountID
}

// allowStepUpAttempt charges the account's step-up bucket before the
// current-password check; settleStepUpAttempt keeps the charge only on
// ErrInvalidCurrentPassword — a wrong password, or the rare verification gone
// stale under a change by the caller's own session — so correct passwords,
// an empty one (ErrCurrentPasswordMissing) and unrelated refusals never
// exhaust it. A proof was charged at its start, so it takes no slot here, and
// the empty reservation gives none back.
func (s *Server) allowStepUpAttempt(writer http.ResponseWriter, accountID string, stepUp services.StepUp) (security.Reservation, bool) {
	if stepUp.Proof != nil {
		return security.Reservation{}, true
	}
	return reserveUnderLimiter(s.authLimiter, writer, stepUpFailureKey(accountID))
}

func (s *Server) settleStepUpAttempt(slot security.Reservation, err error) {
	if !errors.Is(err, services.ErrInvalidCurrentPassword) {
		s.authLimiter.Refund(slot)
	}
}

func (s *Server) handleManagedSession(writer http.ResponseWriter, request *http.Request) {
	var payload managedSessionRequest
	if !decodeBridgeJSON(writer, request, &payload, 4<<10) {
		return
	}
	noteAuditManagedAccount(writer, payload.AccountID)

	result, err := s.managedBridge.CreateManagedSessionExpecting(request.Context(), services.ManagedMintInput{
		AccountID:           payload.AccountID,
		AuthorizedAt:        payload.AuthorizedAt.timePtr(),
		ExpectedFingerprint: payload.ExpectedPhraseFingerprintHex,
		StatePermissions:    payload.StatePermissions,
		ExpectedEntry:       payload.ExpectedNewestEntry.head(),
	})
	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidExpectedEntry):
			writeError(writer, http.StatusBadRequest, "invalid_expected_entry")
		case errors.Is(err, services.ErrInvalidManagedAccount):
			writeError(writer, http.StatusBadRequest, "invalid_managed_account")
		case errors.Is(err, services.ErrInvalidRecoveryPackage):
			writeError(writer, http.StatusBadRequest, "invalid_recovery_package")
		case errors.Is(err, services.ErrInvalidManagedInstant):
			writeError(writer, http.StatusBadRequest, "invalid_managed_instant")
		case errors.Is(err, services.ErrManagedAccountLapsed):
			writeError(writer, http.StatusConflict, "managed_account_lapsed")
		case errors.Is(err, services.ErrManagedAuthorizationRevoked):
			writeError(writer, http.StatusConflict, "managed_authorization_revoked")
		default:
			internalError(writer, err)
		}
		return
	}

	writeJSON(writer, http.StatusOK, newManagedSessionResponse(result))
}

// handleManagedAccountPurge implements DELETE /managed/accounts/{account_id}:
// the machine-to-machine purge half of managed-cloud account deletion. It is
// gated by withManagedBridge (the same MANAGED_BRIDGE_TOKEN bearer as
// POST /managed/session) and relays the path id to the service, which owns
// normalization, the managed-mode guard, and idempotency — a repeat purge of
// an already-erased account reports success, so the managed caller can retry
// after a dropped response.
func (s *Server) handleManagedAccountPurge(writer http.ResponseWriter, request *http.Request) {
	noteAuditManagedAccount(writer, request.PathValue("account_id"))
	err := s.managedBridge.PurgeManagedAccount(request.Context(), request.PathValue("account_id"))
	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidManagedAccount):
			writeError(writer, http.StatusBadRequest, "invalid_managed_account")
		default:
			internalError(writer, err)
		}
		return
	}

	writeJSON(writer, http.StatusOK, map[string]string{"status": "account_purged"})
}

// handleManagedAccountSessionsRevoke implements POST /managed/accounts/
// {account_id}/sessions/revoke: it deletes every sync session of the managed
// account, so one minted before a managed credential change or operator
// revoke stops authenticating. Gated by withManagedBridge like the
// other bridge routes, it takes an {"as_of"} body (absent, the service still
// deletes the sessions and answers invalid_managed_instant; one that fails to
// decode deletes them unstamped and answers invalid_json) and relays the
// path id to ManagedBridgeService.RevokeManagedAccountSessionsAsOf, which owns
// normalization, the managed-mode scope and idempotency: an unknown account,
// one with no sessions and a self-hosted account whose id matches all answer
// the same success, so a repeat is safe and nothing about a self-hosted
// account leaks.
func (s *Server) handleManagedAccountSessionsRevoke(writer http.ResponseWriter, request *http.Request) {
	noteAuditManagedAccount(writer, request.PathValue("account_id"))
	var payload managedSessionsRevokeRequest
	bodyErr := readBridgeJSONBody(writer, request, &payload, 4<<10, true)
	decoded := bodyErr == nil
	asOf := payload.AsOf.timePtr()
	if !decoded {
		asOf = nil
	}
	err := s.managedBridge.RevokeManagedAccountSessionsAsOf(request.Context(), request.PathValue("account_id"), asOf)
	if !decoded && (err == nil || errors.Is(err, services.ErrInvalidManagedInstant)) {
		writeBodyError(writer, bodyErr)
		return
	}
	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidManagedAccount):
			writeError(writer, http.StatusBadRequest, "invalid_managed_account")
		case errors.Is(err, services.ErrInvalidManagedInstant):
			writeError(writer, http.StatusBadRequest, "invalid_managed_instant")
		default:
			internalError(writer, err)
		}
		return
	}

	writeJSON(writer, http.StatusOK, map[string]string{"status": "sessions_revoked"})
}

// handleManagedAccountRecoveryKey implements PUT /managed/accounts/
// {account_id}/recovery-key: the bridge re-key that replaces a managed
// account's wrapped recovery-key package after ovumcy-managed's own
// re-authentication, since a managed session can store only a first package.
// Gated by withManagedBridge; ManagedBridgeService.ReplaceManagedRecoveryKeyPackage
// owns normalization, the package validation shared with PUT /sync/recovery-key,
// and the managed-mode scope, and the one required precondition
// (expected_phrase_fingerprint_hex or expect_absent). The answer carries a
// status only: the package is ciphertext the caller already holds.
func (s *Server) handleManagedAccountRecoveryKey(writer http.ResponseWriter, request *http.Request) {
	noteAuditManagedAccount(writer, request.PathValue("account_id"))
	var payload managedRecoveryKeyPackageRequest
	if !decodeBridgeJSON(writer, request, &payload, 8<<10) {
		return
	}

	err := s.managedBridge.ReplaceManagedRecoveryKeyPackage(request.Context(), request.PathValue("account_id"), services.PutRecoveryKeyPackageInput{
		Algorithm:            payload.Algorithm,
		KDF:                  payload.KDF,
		MnemonicWordCount:    payload.MnemonicWordCount,
		WrapNonceHex:         payload.WrapNonceHex,
		WrappedMasterKeyHex:  payload.WrappedMasterKeyHex,
		PhraseFingerprintHex: payload.PhraseFingerprintHex,
	}, payload.ExpectedPhraseFingerprintHex, payload.ExpectAbsent)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidManagedAccount):
			writeError(writer, http.StatusBadRequest, "invalid_managed_account")
		case errors.Is(err, services.ErrInvalidRecoveryPackage):
			writeError(writer, http.StatusBadRequest, "invalid_recovery_package")
		case errors.Is(err, services.ErrManagedAccountNotFound):
			writeError(writer, http.StatusNotFound, "managed_account_not_found")
		case errors.Is(err, services.ErrRecoveryKeyConflict):
			writeError(writer, http.StatusConflict, "recovery_key_conflict")
		case errors.Is(err, services.ErrProtocol2Required):
			writeError(writer, http.StatusConflict, "protocol_2_required")
		default:
			internalError(writer, err)
		}
		return
	}

	writeJSON(writer, http.StatusOK, map[string]string{"status": "recovery_key_replaced"})
}

// handleManagedAccountPremium implements POST /managed/accounts/{account_id}
// /premium: the entitlement-lapse signal half of the sync-side lapse-cleanup
// design documented in docs/self-hosting.md ("Entitlement-Lapse Cleanup")
// and SECURITY.md. It is gated by withManagedBridge — the same
// MANAGED_BRIDGE_TOKEN bearer as
// POST /managed/session and the account-purge endpoint — and relays the
// path id and the request body's active flag and as-of instant to
// ManagedBridgeService.SetAccountLapseSignal, which owns normalization, the
// managed-mode guard, signal ordering, idempotency, and (for active=false)
// the immediate session revocation. This is a lifecycle signal only: the
// request and response never carry anything beyond the account id, the
// boolean flag and its timestamp, so no health-adjacent content ever crosses
// the bridge.
func (s *Server) handleManagedAccountPremium(writer http.ResponseWriter, request *http.Request) {
	noteAuditManagedAccount(writer, request.PathValue("account_id"))
	var payload managedAccountPremiumRequest
	if !decodeBridgeJSON(writer, request, &payload, 4<<10) {
		return
	}
	if payload.Active == nil {
		writeError(writer, http.StatusBadRequest, "invalid_entitlement_signal")
		return
	}
	active := *payload.Active

	err := s.managedBridge.SetAccountLapseSignal(request.Context(), request.PathValue("account_id"), active, payload.AsOf.Time)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidManagedAccount):
			writeError(writer, http.StatusBadRequest, "invalid_managed_account")
		case errors.Is(err, services.ErrInvalidEntitlementSignal):
			writeError(writer, http.StatusBadRequest, "invalid_entitlement_signal")
		case errors.Is(err, services.ErrStaleEntitlementSignal):
			writeError(writer, http.StatusConflict, "stale_entitlement_signal")
		default:
			internalError(writer, err)
		}
		return
	}

	if active {
		writeJSON(writer, http.StatusOK, map[string]string{"status": "lapse_cleared"})
		return
	}
	writeJSON(writer, http.StatusOK, map[string]string{"status": "lapse_recorded"})
}

func (s *Server) handleCapabilities(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	if !s.allowSessionReadRequestForAccount(writer, request, account.ID) {
		return
	}

	writeJSON(writer, http.StatusOK, s.sync.CapabilitiesForAccount(account))
}

// accountSessionView is the GET /auth/session response: the minimal
// account-scoped state a client needs to show live status — notably whether
// TOTP two-factor is currently enabled — without inferring it from a login
// challenge.
type accountSessionView struct {
	AccountID   string `json:"account_id"`
	Login       string `json:"login"`
	TOTPEnabled bool   `json:"totp_enabled"`
	// PendingPasswordResetEffectiveAt is present only while a delayed
	// recovery-code reset is held for the account (GET /account/pending-reset).
	PendingPasswordResetEffectiveAt *time.Time `json:"pending_password_reset_effective_at,omitempty"`
}

func (s *Server) handleCurrentSession(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	if !s.allowSessionReadRequestForAccount(writer, request, account.ID) {
		return
	}

	view := accountSessionView{
		AccountID:   account.ID,
		Login:       account.Login,
		TOTPEnabled: account.TOTPEnabled,
	}
	// Only a TOTP-enrolled account can have a held reset.
	if account.TOTPEnabled {
		pending, found, err := s.auth.GetPendingPasswordReset(request.Context(), account.ID)
		if err != nil {
			writeError(writer, http.StatusInternalServerError, "internal_error")
			return
		}
		if found {
			view.PendingPasswordResetEffectiveAt = &pending.EffectiveAt
		}
	}
	writeJSON(writer, http.StatusOK, view)
}

func (s *Server) handleAttachDevice(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	var payload deviceRequest
	if !decodeJSON(writer, request, &payload, 4<<10) {
		return
	}

	device, err := s.sync.AttachDeviceForSession(
		request.Context(),
		account.ID,
		security.HashToken(bearerTokenFromRequest(request)),
		payload.DeviceID,
		payload.DeviceLabel,
	)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidDevice):
			writeError(writer, http.StatusBadRequest, "invalid_device")
		case errors.Is(err, services.ErrTooManyDevices):
			writeError(writer, http.StatusConflict, "too_many_devices")
		case errors.Is(err, services.ErrSessionDeviceBound):
			writeError(writer, http.StatusConflict, "session_device_bound")
		case errors.Is(err, services.ErrUnauthorized):
			writeError(writer, http.StatusUnauthorized, "unauthorized")
		default:
			internalError(writer, err)
		}
		return
	}

	writeJSON(writer, http.StatusOK, device)
}

func (s *Server) handleListDevices(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	devices, err := s.sync.ListDevices(request.Context(), account.ID)
	if err != nil {
		internalError(writer, err)
		return
	}

	writeJSON(writer, http.StatusOK, deviceListResponse{Devices: devices})
}

func (s *Server) handleRemoveDevice(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	// The body is optional: only a TOTP-enrolled account needs one, to carry
	// the password and the code.
	var payload deviceRemoveRequest
	stepUp, ok := s.readStepUp(writer, request, account, opaque.RemoveDevice, request.PathValue("device_id"), &payload, &payload.CurrentPassword, 4<<10)
	if !ok {
		return
	}

	// Only an enrolled account's removal checks a password, so only it draws
	// on the shared step-up bucket; a session-only removal must neither be
	// blocked by that bucket nor earn refunds from it. account is the withAuth
	// snapshot: an enrollment committing after it makes the service refuse
	// (stepUp.Unmetered) rather than compare a password this bucket never saw.
	checksPassword := account.TOTPEnabled
	var stepUpSlot security.Reservation
	if checksPassword {
		if stepUpSlot, ok = s.allowStepUpAttempt(writer, account.ID, stepUp); !ok {
			return
		}
	}
	stepUp.TOTPCode = payload.Code
	stepUp.Unmetered = !checksPassword && stepUp.Proof == nil
	// device_id comes from the path; the delete is scoped to the authenticated
	// account in the query, so a caller can only remove its own devices.
	err := s.sync.RemoveDevice(request.Context(), account.ID, stepUp, request.PathValue("device_id"))
	if checksPassword {
		s.settleStepUpAttempt(stepUpSlot, err)
	}
	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidDevice):
			writeError(writer, http.StatusBadRequest, "invalid_device")
		case errors.Is(err, services.ErrDeviceNotFound):
			writeError(writer, http.StatusNotFound, "device_not_found")
		default:
			mapTOTPError(writer, err)
		}
		return
	}

	writeJSON(writer, http.StatusOK, map[string]string{"status": "removed"})
}

func (s *Server) handlePutBlob(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {

	if !s.acquireBlobSlot(request.Context(), writer, account.ID) {
		return
	}
	defer s.releaseBlobSlot(account.ID)

	var payload blobPutRequest
	if !decodeJSON(writer, request, &payload, s.maxBlobRequestBytes) {
		return
	}

	ciphertext, err := base64.StdEncoding.DecodeString(payload.CiphertextBase64)
	if err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_ciphertext")
		return
	}

	// expected_generation is required (0 = no blob stored yet); an absent or
	// null field is refused before anything is written.
	if payload.ExpectedGeneration == nil {
		writeError(writer, http.StatusBadRequest, "invalid_blob")
		return
	}

	blob, err := s.sync.PutBlob(request.Context(), account.ID, security.HashToken(bearerTokenFromRequest(request)), services.PutBlobInput{
		SchemaVersion:  payload.SchemaVersion,
		Generation:     payload.Generation,
		ChecksumSHA256: payload.ChecksumSHA256,
		Ciphertext:     ciphertext,

		ExpectedGeneration: payload.ExpectedGeneration,
		ExpectedChecksum:   payload.ExpectedChecksum,
	})
	if err != nil {
		writeBlobPutError(writer, err)
		return
	}

	writeJSON(writer, http.StatusOK, blobResponseFromModel(blob))
}

func (s *Server) handlePutRecoveryKey(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	var payload recoveryKeyPackageRequest
	stepUp, ok := s.readStepUp(writer, request, account, opaque.RecoveryKey, "", &payload, &payload.CurrentPassword, 8<<10)
	if !ok {
		return
	}
	input := services.PutRecoveryKeyPackageInput{
		Algorithm:            payload.Algorithm,
		KDF:                  payload.KDF,
		MnemonicWordCount:    payload.MnemonicWordCount,
		WrapNonceHex:         payload.WrapNonceHex,
		WrappedMasterKeyHex:  payload.WrappedMasterKeyHex,
		PhraseFingerprintHex: payload.PhraseFingerprintHex,
	}
	// Ahead of the step-up bucket: clients re-put on every upload and abort it
	// on a refusal, so a spent bucket must not stall sync.
	unchanged, isUnchanged, err := s.sync.UnchangedRecoveryKeyPackage(request.Context(), account.ID, input)
	if err != nil {
		mapTOTPError(writer, err)
		return
	}
	if isUnchanged {
		writeJSON(writer, http.StatusOK, recoveryKeyPackageResponseFromModel(unchanged))
		return
	}
	// A managed account checks no password, so its first put neither waits on
	// the step-up bucket nor earns refunds from it.
	checksPassword := account.Mode != "managed"
	var stepUpSlot security.Reservation
	if checksPassword {
		if stepUpSlot, ok = s.allowStepUpAttempt(writer, account.ID, stepUp); !ok {
			return
		}
	}
	stepUp.TOTPCode = payload.Code
	recoveryKeyPackage, err := s.sync.PutRecoveryKeyPackage(request.Context(), account.ID, stepUp, input)
	if checksPassword {
		s.settleStepUpAttempt(stepUpSlot, err)
	}
	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidRecoveryPackage):
			writeError(writer, http.StatusBadRequest, "invalid_recovery_package")
		case errors.Is(err, services.ErrManagedRecoveryKeyOverwrite):
			writeError(writer, http.StatusForbidden, "managed_recovery_key_overwrite")
		case errors.Is(err, services.ErrRecoveryKeyConflict):
			writeError(writer, http.StatusConflict, "recovery_key_conflict")
		default:
			mapTOTPError(writer, err)
		}
		return
	}

	writeJSON(writer, http.StatusOK, recoveryKeyPackageResponseFromModel(recoveryKeyPackage))
}

// handlePutRekey implements PUT /sync/rekey: a recovery-key package and the
// blob sealed under it, written in one transaction (services.SyncService.Rekey).
// The blob slot is held from before the decode, as on PUT /sync/blob; the
// step-up bucket is charged only for a package that differs from the stored
// one, as on PUT /sync/recovery-key.
func (s *Server) handlePutRekey(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	if !s.acquireBlobSlot(request.Context(), writer, account.ID) {
		return
	}
	defer s.releaseBlobSlot(account.ID)

	var payload rekeyRequest
	stepUp, ok := s.readStepUp(writer, request, account, opaque.Rekey, "", &payload, &payload.CurrentPassword, s.maxBlobRequestBytes+8<<10)
	if !ok {
		return
	}
	ciphertext, err := base64.StdEncoding.DecodeString(payload.Blob.CiphertextBase64)
	if err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_ciphertext")
		return
	}
	input := services.RekeyInput{
		RecoveryKey: services.PutRecoveryKeyPackageInput{
			Algorithm:            payload.RecoveryKey.Algorithm,
			KDF:                  payload.RecoveryKey.KDF,
			MnemonicWordCount:    payload.RecoveryKey.MnemonicWordCount,
			WrapNonceHex:         payload.RecoveryKey.WrapNonceHex,
			WrappedMasterKeyHex:  payload.RecoveryKey.WrappedMasterKeyHex,
			PhraseFingerprintHex: payload.RecoveryKey.PhraseFingerprintHex,
		},
		Blob: services.PutBlobInput{
			SchemaVersion:  payload.Blob.SchemaVersion,
			Generation:     payload.Blob.Generation,
			ChecksumSHA256: payload.Blob.ChecksumSHA256,
			Ciphertext:     ciphertext,
		},
		ExpectedGeneration: payload.ExpectedGeneration,
	}

	_, isUnchanged, err := s.sync.UnchangedRecoveryKeyPackage(request.Context(), account.ID, input.RecoveryKey)
	if err != nil {
		mapTOTPError(writer, err)
		return
	}
	input.KeepStoredPackage = isUnchanged
	checksPassword := !isUnchanged && account.Mode != "managed"
	var stepUpSlot security.Reservation
	if checksPassword {
		if stepUpSlot, ok = s.allowStepUpAttempt(writer, account.ID, stepUp); !ok {
			return
		}
	}
	stepUp.TOTPCode = payload.Code
	recoveryKeyPackage, blob, err := s.sync.Rekey(request.Context(), account.ID, stepUp, input)
	if checksPassword {
		s.settleStepUpAttempt(stepUpSlot, err)
	}
	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidRecoveryPackage):
			writeError(writer, http.StatusBadRequest, "invalid_recovery_package")
		case errors.Is(err, services.ErrInvalidBlob):
			writeError(writer, http.StatusBadRequest, "invalid_blob")
		case errors.Is(err, services.ErrStaleGeneration):
			writeError(writer, http.StatusConflict, "stale_generation")
		case errors.Is(err, services.ErrRecoveryKeyChanged):
			writeError(writer, http.StatusConflict, "recovery_key_conflict") // codecov:ignore -- TOCTOU race: the package is replaced between this handler's unchanged read and the write's in-transaction re-check; not deterministically reachable in-process, and the refusal itself is covered by TestRekeyKeepPackageRefusesAReplacedPackage and TestReplaceRecoveryKeyAndBlobKeepModeRefusesAChangedPackage.
		case errors.Is(err, services.ErrManagedRecoveryKeyOverwrite):
			writeError(writer, http.StatusForbidden, "managed_recovery_key_overwrite")
		case errors.Is(err, services.ErrRecoveryKeyConflict):
			writeError(writer, http.StatusConflict, "recovery_key_conflict")
		default:
			mapTOTPError(writer, err)
		}
		return
	}

	writeJSON(writer, http.StatusOK, rekeyResponse{
		RecoveryKey: recoveryKeyPackageResponseFromModel(recoveryKeyPackage),
		Blob:        blobResponseFromModel(blob),
	})
}

func (s *Server) handleGetBlob(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	if !s.acquireBlobSlot(request.Context(), writer, account.ID) {
		return
	}
	defer s.releaseBlobSlot(account.ID)

	blob, err := s.sync.GetBlob(request.Context(), account.ID)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrBlobNotFound):
			writeError(writer, http.StatusNotFound, "blob_not_found")
		default:
			internalError(writer, err)
		}
		return
	}

	writeJSON(writer, http.StatusOK, blobResponseFromModel(blob))
}

func (s *Server) handleGetRecoveryKey(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	recoveryKeyPackage, err := s.sync.GetRecoveryKeyPackage(request.Context(), account.ID)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrRecoveryPackageNotFound):
			writeError(writer, http.StatusNotFound, "recovery_package_not_found")
		default:
			internalError(writer, err)
		}
		return
	}

	writeJSON(writer, http.StatusOK, recoveryKeyPackageResponseFromModel(recoveryKeyPackage))
}

func (s *Server) withAuth(next func(http.ResponseWriter, *http.Request, models.Account)) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		// The session lookup is server work a caller without a session can
		// trigger, so a per-client-IP bucket gates it. Only failed lookups
		// stay charged: a valid session refunds its slot and is metered per
		// account inside the handler, so callers sharing one address (a NAT)
		// are not throttled by one another's legitimate traffic.
		key := unauthenticatedRateLimitKeyPrefix + s.clientIPForRateLimit(request)
		slot, ok := reserveUnderLimiter(s.sessionReadLimiter, writer, key)
		if !ok {
			return
		}

		account, err := s.auth.Authenticate(request.Context(), bearerTokenFromRequest(request))
		if err != nil {
			if errors.Is(err, services.ErrUnauthorized) {
				noteAuditGateRefused(writer, auditGateBearer)
				writeError(writer, http.StatusUnauthorized, "unauthorized")
				return
			}
			// A store failure is not the caller's failed attempt.
			s.sessionReadLimiter.Refund(slot)
			internalError(writer, err)
			return
		}
		s.sessionReadLimiter.Refund(slot)
		noteAuditAccount(writer, account.ID)

		status := &statusRecorder{ResponseWriter: writer}
		next(status, request, account)
		// A handler's own 429 re-charges the slot: the lookup above was spent
		// anyway, and a caller already over its per-account budget must not
		// keep paying for it from a fresh bucket.
		if status.code == http.StatusTooManyRequests {
			s.sessionReadLimiter.Allow(key)
		}
	}
}

// statusRecorder remembers the status a handler wrote.
type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
	r.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// requireSyncEnabled gates the device, recovery-key and blob routes (inside
// withAuth) on the account's own capability document: a session whose
// account reports sync_enabled=false (a managed account without premium)
// gets 403 sync_disabled. It backs the lapse revocation for a session minted
// in a race with it. GET /sync/capabilities is not gated, so the client can
// still read why.
//
// meter is the route's per-account limiter and runs ahead of the gate, so a
// refused account is metered like any other: a captured session must not get
// an unmetered 403 loop, nor an unmetered read of the account's sync state. It
// is also the route's only limiter — a valid session refunds withAuth's per-IP
// slot, and without it a session could drive unbounded blob decodes and
// hashes, device-row upserts or MAX_BLOB_BYTES reads.
func (s *Server) requireSyncEnabled(
	meter func(http.ResponseWriter, *http.Request, string) bool,
	next func(http.ResponseWriter, *http.Request, models.Account),
) func(http.ResponseWriter, *http.Request, models.Account) {
	return func(writer http.ResponseWriter, request *http.Request, account models.Account) {
		if !meter(writer, request, account.ID) {
			return
		}
		if !s.sync.CapabilitiesForAccount(account).SyncEnabled {
			writeError(writer, http.StatusForbidden, "sync_disabled")
			return
		}

		next(writer, request, account)
	}
}

// maxConcurrentBlobTransfers bounds the blob PUTs and GETs holding a body in
// memory at once, server-wide. The per-account meter caps the rate, not the
// overlap: a max-size PUT peaks near 7×MAX_BLOB_BYTES of heap (raw body,
// decoder buffer, base64 string, decoded bytes, the echoed response) and a GET
// near 4×, so the cap holds blob work to about 4×7×MAX_BLOB_BYTES (≈450 MiB at
// the 16 MiB default) whatever the number of sessions.
const maxConcurrentBlobTransfers = 4

// defaultBlobSlotWait caps the slot wait so a PUT that waits the full bound
// still has most of the default 10 s HTTP_READ_TIMEOUT left for its body.
const defaultBlobSlotWait = 2 * time.Second

// minBlobTransferBusyRetryAfterSeconds floors the Retry-After on 503
// blob_transfer_busy: a slot frees when any transfer finishes.
const minBlobTransferBusyRetryAfterSeconds = 2

// blobTransferBusyRetryAfter paces retries at the sync budget's average rate:
// each refused request is metered against the route's per-account bucket, so
// retries alone stay inside it, though the account's other requests on the
// same route (another device's transfer) still draw on it.
func blobTransferBusyRetryAfter(syncCount int, syncWindow time.Duration) int64 {
	if syncCount <= 0 || syncWindow <= 0 {
		return minBlobTransferBusyRetryAfterSeconds
	}
	return max(int64(math.Ceil(syncWindow.Seconds()/float64(syncCount))), minBlobTransferBusyRetryAfterSeconds)
}

// BlobSlotWaitFor bounds the slot wait at a quarter of the shorter HTTP
// timeout, at most defaultBlobSlotWait and at least 1ns (zero would mean the
// default); a non-positive timeout is ignored.
func BlobSlotWaitFor(readTimeout, writeTimeout time.Duration) time.Duration {
	wait := defaultBlobSlotWait
	for _, timeout := range []time.Duration{readTimeout, writeTimeout} {
		if timeout > 0 {
			wait = min(wait, timeout/4)
		}
	}
	return max(wait, time.Nanosecond)
}

// acquireBlobSlot admits one transfer per account: while the account's first
// transfer holds or awaits a slot, a second answers 503 blob_transfer_busy at
// once, so a few accounts cannot hold every slot. Otherwise it waits up to
// blobSlotWait for a slot and past the bound answers the same 503. When the
// request context ends first it writes nothing. A failure takes no slot and
// leaves no account mark behind.
func (s *Server) acquireBlobSlot(ctx context.Context, writer http.ResponseWriter, accountID string) bool {
	if _, busy := s.blobAccounts.LoadOrStore(accountID, struct{}{}); busy {
		s.writeBlobTransferBusy(writer)
		return false
	}
	acquired := false
	defer func() {
		if !acquired {
			s.blobAccounts.Delete(accountID)
		}
	}()
	// A free slot must win even against an already-expired timer.
	select {
	case s.blobSlots <- struct{}{}:
		acquired = true
		return true
	default:
	}
	timer := time.NewTimer(s.blobSlotWait)
	defer timer.Stop()
	select {
	case s.blobSlots <- struct{}{}:
		acquired = true
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		s.writeBlobTransferBusy(writer)
		return false
	}
}

func (s *Server) writeBlobTransferBusy(writer http.ResponseWriter) {
	writer.Header().Set("Retry-After", fmt.Sprint(s.blobBusyRetryAfter))
	writeError(writer, http.StatusServiceUnavailable, "blob_transfer_busy")
}

func (s *Server) releaseBlobSlot(accountID string) {
	<-s.blobSlots
	s.blobAccounts.Delete(accountID)
}

const unauthenticatedRateLimitKeyPrefix = "unauthenticated:"

func (s *Server) withManagedBridge(next http.HandlerFunc) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if s.managedBridgeToken == "" {
			writeError(writer, http.StatusServiceUnavailable, "managed_bridge_disabled")
			return
		}

		// Compare fixed-length digests: ConstantTimeCompare returns at once on
		// unequal lengths, which would leak the configured token's length.
		token := bearerTokenFromRequest(request)
		presented := sha256.Sum256([]byte(token))
		configured := sha256.Sum256([]byte(s.managedBridgeToken))
		if subtle.ConstantTimeCompare(presented[:], configured[:]) != 1 || token == "" {
			noteAuditGateRefused(writer, auditGateBridge)
			writeError(writer, http.StatusUnauthorized, "unauthorized")
			return
		}

		next(writer, request)
	}
}

func bearerTokenFromRequest(request *http.Request) string {
	authorization := request.Header.Get("Authorization")
	// RFC 7235 §2.1: the auth-scheme is case-insensitive, so "bearer" and
	// "BEARER" must authenticate exactly like "Bearer".
	const scheme = "Bearer "
	if len(authorization) < len(scheme) || !strings.EqualFold(authorization[:len(scheme)], scheme) {
		return ""
	}
	return strings.TrimSpace(authorization[len(scheme):])
}

func decodeJSON(writer http.ResponseWriter, request *http.Request, target any, maxBytes int64) bool {
	if err := readJSONBody(writer, request, target, maxBytes); err != nil {
		writeBodyError(writer, err)
		return false
	}
	return true
}

// errInvalidJSONBody marks a body the route cannot accept as JSON (malformed,
// an unknown field, trailing data, an unreadable stream); an oversize body
// is the *http.MaxBytesError itself.
var errInvalidJSONBody = errors.New("invalid_json")

// bodyReadError keeps an oversize-body error as it is and folds every other
// read or decode failure into errInvalidJSONBody.
func bodyReadError(err error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return err
	}
	return errInvalidJSONBody
}

// writeBodyError answers a body refusal: 413 payload_too_large for a body
// over the route's cap, 400 invalid_json for any other.
func writeBodyError(writer http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(writer, http.StatusRequestEntityTooLarge, "payload_too_large")
		return
	}
	writeError(writer, http.StatusBadRequest, "invalid_json")
}

// readJSONBody is decodeJSON without the error answer. On a non-nil error,
// target may be partly filled and must not be used.
func readJSONBody(writer http.ResponseWriter, request *http.Request, target any, maxBytes int64) error {
	defer func() { _ = request.Body.Close() }()
	request.Body = http.MaxBytesReader(writer, request.Body, maxBytes)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return bodyReadError(err)
	}
	// Anything after the first value — even a well-formed `{}` or `null` —
	// is a malformed body, not padding to ignore.
	if err := decoder.Decode(&json.RawMessage{}); !errors.Is(err, io.EOF) {
		return bodyReadError(err)
	}
	return nil
}

// decodeOptionalJSON is decodeJSON for a route whose body may be absent: an
// empty (or all-whitespace) body leaves target at its zero value.
func decodeOptionalJSON(writer http.ResponseWriter, request *http.Request, target any, maxBytes int64) bool {
	if err := readOptionalJSONBody(writer, request, target, maxBytes); err != nil {
		writeBodyError(writer, err)
		return false
	}
	return true
}

// readOptionalJSONBody is decodeOptionalJSON without the error answer; on a
// non-nil error, target must not be used.
func readOptionalJSONBody(writer http.ResponseWriter, request *http.Request, target any, maxBytes int64) error {
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, maxBytes))
	_ = request.Body.Close()
	if err != nil {
		return bodyReadError(err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	request.Body = io.NopCloser(bytes.NewReader(raw))
	return readJSONBody(writer, request, target, maxBytes)
}

func (s *Server) allowAuthRequest(writer http.ResponseWriter, request *http.Request) bool {
	return allowUnderLimiter(
		s.authLimiter,
		writer,
		request.URL.Path+":"+s.clientIPForRateLimit(request),
	)
}

// allowAuthRequestForAccount meters an authenticated credential route (password,
// recovery code, TOTP, account erase) per account under AUTH_RATE_LIMIT_*.
func (s *Server) allowAuthRequestForAccount(
	writer http.ResponseWriter,
	request *http.Request,
	accountID string,
) bool {
	return allowUnderLimiter(s.authLimiter, writer, request.URL.Path+":"+accountID)
}

// allowSyncRequestForAccount meters a sync route (devices, recovery key, blob)
// per account under SYNC_RATE_LIMIT_*, apart from the credential routes: the
// password-guess budget is tight, and a client syncing on every edit must not
// spend it. A step-up on a sync route still draws on the auth limiter's
// stepup:<account> bucket. Routes with a path parameter (DELETE
// /sync/devices/{device_id}) key on a stable route string instead of the path,
// whose varying segment would give each id its own bucket.
func (s *Server) allowSyncRequestForAccount(
	writer http.ResponseWriter,
	request *http.Request,
	accountID string,
) bool {
	return allowUnderLimiter(s.syncLimiter, writer, request.URL.Path+":"+accountID)
}

// allowRemoveDeviceRequestForAccount is allowSyncRequestForAccount for DELETE
// /sync/devices/{device_id}, keyed on a stable route string.
func (s *Server) allowRemoveDeviceRequestForAccount(
	writer http.ResponseWriter,
	_ *http.Request,
	accountID string,
) bool {
	return allowUnderLimiter(s.syncLimiter, writer, "sync_devices_remove:"+accountID)
}

// sessionReadRateLimitMultiplier scales SYNC_RATE_LIMIT_COUNT into the budget
// for the authenticated read-only account-state routes (GET /auth/session,
// GET /account/pending-reset, GET /sync/capabilities, GET /sync/devices). Those
// routes return state the caller's own session already entitles it to, so the
// limiter there is a resource ceiling, not a credential gate: it exists so a
// looping or hostile client cannot drive unbounded session lookups and device queries against a
// single-instance server, and it must sit far above any cadence a real client
// produces.
//
// It is a multiple of the sync knob rather than a knob of its own, so an
// operator who tightens SYNC_RATE_LIMIT_COUNT tightens these proportionally.
// It also gates withAuth's per-IP session lookup. At the 10-per-minute
// default the budget is 300 per minute per account per route — five requests
// a second, sustained — while the app issues these one per screen focus or
// per explicit tap, with no polling timer behind them. A person flipping
// between screens as fast as a person can flip does not approach it; a runaway
// loop hits it immediately.
const sessionReadRateLimitMultiplier = 30

// sessionIssueRateLimitMultiplier scales AUTH_RATE_LIMIT_COUNT into the
// per-account budget of sessions a password login or TOTP-challenge completion
// may issue per AUTH_RATE_LIMIT_WINDOW. A successful sign-in refunds the
// per-IP and identifier slots, so without this ceiling a holder of the
// password could loop cost-12 bcrypt compares and session writes bounded only
// by concurrency. At the 5-per-15-minutes default it is 30 sessions per 15
// minutes per account: well above an owner re-signing in on several devices
// (MAX_SESSIONS_PER_ACCOUNT defaults to 10), while a runaway loop hits it at
// once. Derived from the auth knob, never an env var of its own.
const sessionIssueRateLimitMultiplier = 6

// registerFailureWindow is how long a client address's taken-login refusals
// are counted: a day, so the probe rate that answers "is this login taken"
// is bounded per address over a window an attacker cannot wait out cheaply.
// It is the ceiling MaxRateLimitWindow allows, never an env var of its own.
const registerFailureWindow = 24 * time.Hour

// registerFailureRateLimitMultiplier scales AUTH_RATE_LIMIT_COUNT into the
// taken-login refusals one client address may collect per
// registerFailureWindow (20 at the default): far above an owner mistyping a
// login a few times, far below an enumeration run.
const registerFailureRateLimitMultiplier = 4

const registerFailureKeyPrefix = "register_failure:"

func registerFailureRateLimitCount(authRateLimitCount int) int {
	if authRateLimitCount <= 0 || authRateLimitCount > math.MaxInt/registerFailureRateLimitMultiplier {
		return authRateLimitCount
	}
	return authRateLimitCount * registerFailureRateLimitMultiplier
}

func sessionIssueRateLimitCount(authRateLimitCount int) int {
	if authRateLimitCount <= 0 || authRateLimitCount > math.MaxInt/sessionIssueRateLimitMultiplier {
		return authRateLimitCount
	}
	return authRateLimitCount * sessionIssueRateLimitMultiplier
}

// sessionIssuePeek reports a full account bucket without charging it; the
// service asks before verifying anything.
func (s *Server) sessionIssuePeek(accountID string) bool {
	return s.sessionIssueLimiter.Full("session_issue:" + accountID)
}

// sessionIssueGate charges one issued session to the account's bucket. The
// service calls it only after the credentials verified, and answers a refusal
// as a wrong credential (the peek before verification already does so for a
// full bucket). The managed bridge mint never calls it. The refund returns
// the slot when the session write fails, at most once; a refused charge holds
// no slot, so its refund does nothing.
func (s *Server) sessionIssueGate(accountID string) (refund func(), ok bool) {
	reservation, ok := s.sessionIssueLimiter.Reserve("session_issue:" + accountID)
	if !ok {
		return func() {}, false
	}
	var once sync.Once
	return func() { once.Do(func() { s.sessionIssueLimiter.Refund(reservation) }) }, true
}

// deviceLoginGate charges one device-path login attempt to an account-wide
// bucket on the auth limiter (the same AUTH_RATE_LIMIT_COUNT ceiling and
// window as the per-login budget, no knob of its own). Device ids are listed
// to any session holder, so the per-login-and-device bucket alone would add a
// full budget per device; this bucket keeps the whole device path at one
// budget per window. The service calls it only after the named device is
// confirmed attached to the account. The refund returns the slot (at most
// once) when the attempt issued a session.
func (s *Server) deviceLoginGate(accountID string) (refund func(), ok bool) {
	reservation, ok := s.authLimiter.Reserve("login_device_account:" + accountID)
	if !ok {
		return func() {}, false
	}
	var once sync.Once
	return func() { once.Do(func() { s.authLimiter.Refund(reservation) }) }, true
}

// sessionReadRateLimitCount derives the read budget, leaving a non-positive or
// overflow-prone configured count untouched: a silently negative product would
// invert the intent and make the most generous bucket the strictest one.
// config.Validate already rejects a non-positive SYNC_RATE_LIMIT_COUNT at
// startup, so in a running server this only guards the arithmetic.
func sessionReadRateLimitCount(syncRateLimitCount int) int {
	if syncRateLimitCount <= 0 || syncRateLimitCount > math.MaxInt/sessionReadRateLimitMultiplier {
		return syncRateLimitCount
	}
	return syncRateLimitCount * sessionReadRateLimitMultiplier
}

// allowSessionReadRequestForAccount applies the read-state limiter, keyed per
// route and per authenticated account. Account keying (not client IP) is what
// the ceiling needs: the caller is already authenticated, so the identity that
// can actually spend server resources is the account, and one account roaming
// across addresses must not get a fresh bucket per address.
func (s *Server) allowSessionReadRequestForAccount(
	writer http.ResponseWriter,
	request *http.Request,
	accountID string,
) bool {
	return allowUnderLimiter(s.sessionReadLimiter, writer, request.URL.Path+":"+accountID)
}

// allowUnderLimiter is the single throttled-response path, so every rate-limited
// route answers in exactly one shape: 429 with the stable `rate_limited` key and
// a Retry-After header.
func allowUnderLimiter(limiter *security.RateLimiter, writer http.ResponseWriter, key string) bool {
	_, ok := reserveUnderLimiter(limiter, writer, key)
	return ok
}

// reserveUnderLimiter is allowUnderLimiter for a caller that may give the slot
// back: the reservation it returns is what Refund takes.
func reserveUnderLimiter(limiter *security.RateLimiter, writer http.ResponseWriter, key string) (security.Reservation, bool) {
	slot, ok := limiter.Reserve(key)
	if ok {
		return slot, true
	}
	noteAuditLimiter(writer, limiter)

	writeRateLimited(limiter, writer, slot)
	return slot, false
}

// writeRateLimited answers 429 for a refused reservation, with the seconds
// left in the spent window (rounded up, at least 1), so a configured AUTH_ or
// SYNC_RATE_LIMIT_WINDOW is reflected, not a fixed 60.
func writeRateLimited(limiter *security.RateLimiter, writer http.ResponseWriter, refused security.Reservation) {
	seconds := max(int64(math.Ceil(limiter.RetryAfter(refused).Seconds())), 1)
	writer.Header().Set("Retry-After", fmt.Sprint(seconds))
	writeError(writer, http.StatusTooManyRequests, "rate_limited")
}

// reserveLoginIdentifier charges the per-login-identifier ceiling on
// top of the per-IP allowAuthRequest gate. Without this layer, a distributed
// attacker with a stolen password can brute-force the TOTP second factor
// across many source IPs (per-IP limiter stops one source; identifier-keyed
// limiter caps total per-account throughput, which is what matters for
// account brute-force).
//
// Empty/whitespace identifiers are accepted without consuming a slot so the
// downstream credential-validation path can return its canonical
// invalid-credentials response instead of an unrelated 429.
//
// It writes no answer: a spent bucket falls through to the device path in
// handleLogin, which owns the 429.
func (s *Server) reserveLoginIdentifier(login string) (security.Reservation, bool) {
	key, keyed := loginIdentifierKey(login)
	if !keyed {
		return security.Reservation{}, true
	}
	return s.authLimiter.Reserve(key)
}

// loginDeviceKey is the bucket a login past its identifier budget is charged
// to: the hashed login together with the device it names, so a stranger's
// device ids never touch the owner's. A device id over MaxDeviceIDBytes or
// empty names nothing a device can have, and opens no bucket.
func loginDeviceKey(login string, deviceID string) (string, bool) {
	normalized := security.NormalizeLogin(login)
	if normalized == "" || deviceID == "" || len(deviceID) > services.MaxDeviceIDBytes {
		return "", false
	}
	return "login_device:" + security.HashToken(normalized+"\x00"+deviceID), true
}

// loginIdentifierKey is the one place the identifier bucket's key is derived,
// so charge, refund and clear always address the same bucket. The login is
// hashed so a key costs the limiter a fixed 81 bytes, not up to the 4 KB body,
// and the in-memory map holds no login in the clear.
func loginIdentifierKey(login string) (string, bool) {
	normalized := security.NormalizeLogin(login)
	if normalized == "" {
		return "", false
	}
	return "login_identifier:" + security.HashToken(normalized), true
}

func (s *Server) clearLoginIdentifier(login string) {
	if key, ok := loginIdentifierKey(login); ok {
		s.authLimiter.Reset(key)
	}
}

// clientIPForRateLimit resolves the rate-limit key for the caller. X-Real-IP is
// never read: a proxy that passes it through verbatim hands the client the
// key, and when every forwarded hop is trusted (a NAT gateway inside the
// trusted range) nothing in the chain vouches for it. All X-Forwarded-For
// header lines count — a proxy may append its own line instead of extending
// the first.
func (s *Server) clientIPForRateLimit(request *http.Request) string {
	remoteAddr, ok := parseClientIP(strings.TrimSpace(request.RemoteAddr))
	if !ok {
		return strings.TrimSpace(request.RemoteAddr)
	}

	if s.isTrustedProxy(remoteAddr) {
		forwardedFor := strings.Join(request.Header.Values("X-Forwarded-For"), ",")
		if forwarded, ok := forwardedClientIP(forwardedFor, s.isTrustedProxy); ok {
			return rateLimitKeyForAddr(forwarded)
		}
	}

	return rateLimitKeyForAddr(remoteAddr)
}

// ipv6RateLimitPrefixBits is the IPv6 bucket width: a single subscriber is
// routinely handed a whole /64, so per-address keying would give one caller
// 2^64 buckets.
const ipv6RateLimitPrefixBits = 64

func rateLimitKeyForAddr(addr netip.Addr) string {
	if addr.Is6() {
		return netip.PrefixFrom(addr, ipv6RateLimitPrefixBits).Masked().String()
	}
	return addr.String()
}

func (s *Server) isTrustedProxy(addr netip.Addr) bool {
	for _, prefix := range s.trustedProxyCIDRs {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func parseTrustedProxyCIDRs(values []string) []netip.Prefix {
	result := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		// Values are validated by config.Validate at startup; a parse
		// failure here can only mean the entry never passed validation.
		prefix, err := config.ParseTrustedProxyCIDR(value)
		if err != nil {
			continue
		}
		result = append(result, prefix)
	}
	return result
}

// forwardedClientIP resolves the real client from an X-Forwarded-For header
// under the trusted-proxy model: it returns the rightmost entry that is not
// itself a trusted proxy. A conforming reverse proxy appends the peer it
// received the request from to the RIGHT of any client-supplied value, so the
// rightmost non-trusted address is the real client and anything an untrusted
// client prepends is ignored. Selecting the leftmost entry instead would let a
// client mint an unbounded number of rate-limit buckets by spoofing it
// (CWE-348). Empty segments are skipped; an unparseable one ends the walk
// with no result, since a proxy that records a client as "unknown" vouches for
// nothing to its left. Callers must already have confirmed the immediate peer
// (RemoteAddr) is a trusted proxy before honoring the header.
func forwardedClientIP(value string, isTrusted func(netip.Addr) bool) (netip.Addr, bool) {
	parts := strings.Split(value, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		if strings.TrimSpace(parts[i]) == "" {
			continue
		}
		addr, ok := parseClientIP(parts[i])
		if !ok {
			return netip.Addr{}, false
		}
		if isTrusted(addr) {
			continue
		}
		return addr, true
	}
	return netip.Addr{}, false
}

func parseClientIP(value string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return netip.Addr{}, false
	}

	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = host
	}
	trimmed = strings.Trim(trimmed, "[]")

	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}

	// Canonicalize the rate-limit key: Unmap folds ::ffff:1.2.3.4 onto
	// 1.2.3.4, and WithZone("") strips any IPv6 zone. A remote client's IP
	// never legitimately carries a zone, and leaving it would let an IPv6
	// caller behind a trusted proxy mint distinct buckets for one address by
	// varying %zone in a forwarded header.
	return addr.Unmap().WithZone(""), true
}

func writeError(writer http.ResponseWriter, status int, key string) {
	writeJSON(writer, status, map[string]string{"error": key})
}

func writeJSON(writer http.ResponseWriter, status int, payload any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(payload)
}

func encodedBlobRequestLimit(maxBlobBytes int) int64 {
	if maxBlobBytes <= 0 {
		return 24 << 20
	}

	base64Bytes := ((int64(maxBlobBytes) + 2) / 3) * 4
	return base64Bytes + 8<<10
}

// registerRequest holds the password, or in its place the registration record
// and the ticket that POST /auth/opaque/register gave for it.
type registerRequest struct {
	Login              string `json:"login"`
	Password           string `json:"password"`
	Ticket             string `json:"ticket"`
	RegistrationRecord string `json:"registration_record"`
}

// loginRequest is the login body: credentials plus an optional device id.
// Released clients omit it and keep the plain behaviour.
type loginRequest struct {
	Login    string `json:"login"`
	Password string `json:"password"`
	DeviceID string `json:"device_id,omitempty"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
	// RegistrationRecord takes the place of both passwords beside a proof.
	RegistrationRecord string `json:"registration_record"`
	Code               string `json:"code"`
}

type forgotPasswordRequest struct {
	Login        string `json:"login"`
	RecoveryCode string `json:"recovery_code"`
}

type resetPasswordRequest struct {
	ResetToken  string `json:"reset_token"`
	NewPassword string `json:"new_password"`
	// Ticket and RegistrationRecord take the place of the new password.
	Ticket             string `json:"ticket"`
	RegistrationRecord string `json:"registration_record"`
	// Code is a current TOTP code, optional: with it a TOTP-enrolled account
	// resets at once and keeps TOTP; without it the reset is held.
	Code string `json:"code"`
}

type regenerateRecoveryCodeRequest struct {
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
}

type totpEnrollRequest struct {
	CurrentPassword string `json:"current_password"`
}

type totpVerifyRequest struct {
	Code string `json:"code"`
}

type totpDisableRequest struct {
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
}

type totpChallengeRequest struct {
	ChallengeID string `json:"challenge_id"`
	Code        string `json:"code"`
}

// managedSessionRequest: AuthorizedAt (required, RFC 3339) is when the
// managed service authorized this sign-in. ExpectedPhraseFingerprintHex
// (optional) is the account's current recovery-phrase fingerprint as
// ovumcy-managed last saw it; it binds the minted session's first package.
// StatePermissions and ExpectedNewestEntry (both optional) are
// services.ManagedMintInput's.
type managedSessionRequest struct {
	AccountID                    string                `json:"account_id"`
	AuthorizedAt                 *bridgeInstant        `json:"authorized_at"`
	ExpectedPhraseFingerprintHex *string               `json:"expected_phrase_fingerprint_hex"`
	StatePermissions             bool                  `json:"state_permissions"`
	ExpectedNewestEntry          *expectedEntryRequest `json:"expected_newest_entry"`
}

// managedSessionsRevokeRequest is the POST /managed/accounts/
// {account_id}/sessions/revoke body; AsOf (required, RFC 3339) is when the managed
// service decided the revoke.
type managedSessionsRevokeRequest struct {
	AsOf *bridgeInstant `json:"as_of"`
}

// managedAccountPremiumRequest is the POST /managed/accounts/{account_id}
// /premium body. Active false records an entitlement lapse; true reactivates
// after one. Active is required: a pointer, so `{}` or `null` is refused
// rather than read as a lapse. AsOf is the managed service's observation
// instant (RFC 3339), required for both; the zero value means omitted and is
// refused.
type managedAccountPremiumRequest struct {
	Active *bool         `json:"active"`
	AsOf   bridgeInstant `json:"as_of"`
}

type deviceRequest struct {
	DeviceID    string `json:"device_id"`
	DeviceLabel string `json:"device_label"`
}

type deviceListResponse struct {
	Devices []models.Device `json:"devices"`
}

type blobPutRequest struct {
	SchemaVersion    int    `json:"schema_version"`
	Generation       int64  `json:"generation"`
	ChecksumSHA256   string `json:"checksum_sha256"`
	CiphertextBase64 string `json:"ciphertext_base64"`

	ExpectedGeneration *int64                    `json:"expected_generation"`
	ExpectedChecksum   services.ExpectedChecksum `json:"expected_checksum_sha256"`
}

type blobResponse struct {
	SchemaVersion    int    `json:"schema_version"`
	Generation       int64  `json:"generation"`
	ChecksumSHA256   string `json:"checksum_sha256"`
	CiphertextBase64 string `json:"ciphertext_base64"`
	CiphertextSize   int    `json:"ciphertext_size"`
	UpdatedAt        string `json:"updated_at"`
}

// managedRecoveryKeyPackageRequest is the bridge re-key body: the package
// fields of recoveryKeyPackageRequest without the step-up ones, which the
// bridge does not take (an unknown field is refused), plus exactly one
// required precondition: the expected fingerprint of the package being
// replaced, or expect_absent for a first put that must not overwrite one.
// Neither, or both, is refused as invalid_recovery_package.
type managedRecoveryKeyPackageRequest struct {
	Algorithm                    string  `json:"algorithm"`
	KDF                          string  `json:"kdf"`
	MnemonicWordCount            int     `json:"mnemonic_word_count"`
	WrapNonceHex                 string  `json:"wrap_nonce_hex"`
	WrappedMasterKeyHex          string  `json:"wrapped_master_key_hex"`
	PhraseFingerprintHex         string  `json:"phrase_fingerprint_hex"`
	ExpectedPhraseFingerprintHex *string `json:"expected_phrase_fingerprint_hex"`
	ExpectAbsent                 bool    `json:"expect_absent"`
}

type recoveryKeyPackageRequest struct {
	Algorithm            string `json:"algorithm"`
	KDF                  string `json:"kdf"`
	MnemonicWordCount    int    `json:"mnemonic_word_count"`
	WrapNonceHex         string `json:"wrap_nonce_hex"`
	WrappedMasterKeyHex  string `json:"wrapped_master_key_hex"`
	PhraseFingerprintHex string `json:"phrase_fingerprint_hex"`
	CurrentPassword      string `json:"current_password"`
	Code                 string `json:"code"`
}

// rekeyRequest is PUT /sync/rekey's body. ExpectedGeneration is required
// (0 = no blob stored yet).
type rekeyRequest struct {
	RecoveryKey        rekeyRecoveryKeyRequest `json:"recovery_key"`
	Blob               rekeyBlobRequest        `json:"blob"`
	ExpectedGeneration *int64                  `json:"expected_generation"`
	CurrentPassword    string                  `json:"current_password"`
	Code               string                  `json:"code"`
}

// rekeyRecoveryKeyRequest omits the bridge's expected_phrase_fingerprint_hex:
// this route does not honor it, so decodeJSON must refuse it as unknown.
type rekeyRecoveryKeyRequest struct {
	Algorithm            string `json:"algorithm"`
	KDF                  string `json:"kdf"`
	MnemonicWordCount    int    `json:"mnemonic_word_count"`
	WrapNonceHex         string `json:"wrap_nonce_hex"`
	WrappedMasterKeyHex  string `json:"wrapped_master_key_hex"`
	PhraseFingerprintHex string `json:"phrase_fingerprint_hex"`
}

type rekeyBlobRequest struct {
	SchemaVersion    int    `json:"schema_version"`
	Generation       int64  `json:"generation"`
	ChecksumSHA256   string `json:"checksum_sha256"`
	CiphertextBase64 string `json:"ciphertext_base64"`
}

type rekeyResponse struct {
	RecoveryKey recoveryKeyPackageResponse `json:"recovery_key"`
	Blob        blobResponse               `json:"blob"`
}

type accountDeleteRequest struct {
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
}

type deviceRemoveRequest struct {
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
}

type recoveryKeyPackageResponse struct {
	Algorithm            string `json:"algorithm"`
	KDF                  string `json:"kdf"`
	MnemonicWordCount    int    `json:"mnemonic_word_count"`
	WrapNonceHex         string `json:"wrap_nonce_hex"`
	WrappedMasterKeyHex  string `json:"wrapped_master_key_hex"`
	PhraseFingerprintHex string `json:"phrase_fingerprint_hex"`
	UpdatedAt            string `json:"updated_at"`
}

func blobResponseFromModel(blob models.EncryptedBlob) blobResponse {
	return blobResponse{
		SchemaVersion:    blob.SchemaVersion,
		Generation:       blob.Generation,
		ChecksumSHA256:   blob.ChecksumSHA256,
		CiphertextBase64: base64.StdEncoding.EncodeToString(blob.Ciphertext),
		CiphertextSize:   blob.CiphertextSize,
		UpdatedAt:        blob.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
}

func recoveryKeyPackageResponseFromModel(
	recoveryKeyPackage models.RecoveryKeyPackage,
) recoveryKeyPackageResponse {
	return recoveryKeyPackageResponse{
		Algorithm:            recoveryKeyPackage.Algorithm,
		KDF:                  recoveryKeyPackage.KDF,
		MnemonicWordCount:    recoveryKeyPackage.MnemonicWordCount,
		WrapNonceHex:         recoveryKeyPackage.WrapNonceHex,
		WrappedMasterKeyHex:  recoveryKeyPackage.WrappedMasterKeyHex,
		PhraseFingerprintHex: recoveryKeyPackage.PhraseFingerprintHex,
		UpdatedAt:            recoveryKeyPackage.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
}
