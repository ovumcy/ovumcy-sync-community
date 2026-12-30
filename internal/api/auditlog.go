package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// Security event log: one structured entry per authentication outcome and per
// refused gate, written after the response is complete. An entry carries the
// event name, the route PATTERN (never the request path, which can hold ids),
// the result, the status, the stable error key, the account id when the
// request resolved one, and the CLASS of the rate limiter on a 429. The client
// address, as the rate limiter resolves it, is added only when the operator
// turns LOG_CLIENT_IP on.
//
// It never carries a login, a password, a token, a TOTP code, secret or
// challenge id, a recovery code, the Authorization header, or any request body
// or query: the entry is built from the route pattern, the status, the error
// key the response already sent, and values this file's notes set from
// server-side state only.

const (
	auditResultSuccess     = "success"
	auditResultFailure     = "failure"
	auditResultRateLimited = "rate_limited"
	auditResultRefused     = "refused"
	auditResultError       = "error"

	limiterClassTOTPBudget = "totp_budget"

	// The token gates name their own event when they refuse: a 401 is
	// bearer_invalid only when the session check wrote it, never because of
	// its status alone.
	auditGateBearer  = "bearer_invalid"
	auditGateMetrics = "metrics_token_invalid"
	auditGateBridge  = "bridge_token_invalid"
)

// auditTOTPCodeRoutes are the routes where a TOTP code is the factor being
// checked, not a step-up: a wrong or replayed code there is the route's own
// failure (a sign-in challenge, completing enrollment), not step_up_failure.
var auditTOTPCodeRoutes = map[string]bool{
	"POST /auth/login":          true,
	"POST /auth/totp/challenge": true,
	"POST /auth/totp/verify":    true,
	"POST /auth/reset-password": true,
}

// auditRouteEvents names the routes whose every outcome is an event. Any other
// route logs only its gate refusals (a bad bearer, a 429, a host or origin
// refusal), input it refused (400, 413, 415) and its 500s.
var auditRouteEvents = map[string]string{
	"POST /auth/register":                                 "register",
	"POST /auth/login":                                    "login",
	"POST /auth/opaque/register":                          "register_start",
	"POST /auth/opaque/start":                             "sign_in_start",
	"POST /auth/totp/challenge":                           "totp_challenge",
	"POST /auth/totp/enroll":                              "totp_enroll_start",
	"POST /auth/totp/verify":                              "totp_enable",
	"POST /auth/totp/disable":                             "totp_disable",
	"POST /auth/change-password":                          "password_change",
	"POST /auth/forgot-password":                          "password_reset_request",
	"POST /auth/reset-password":                           "password_reset",
	"POST /auth/recovery-code/regenerate":                 "recovery_code_regenerate",
	"DELETE /account/pending-reset":                       "password_reset_cancel",
	"DELETE /account":                                     "account_delete",
	"DELETE /auth/session":                                "session_revoke",
	"POST /managed/session":                               "managed_session",
	"DELETE /managed/accounts/{account_id}":               "managed_account_purge",
	"POST /managed/accounts/{account_id}/sessions/revoke": "session_revoke",
	"PUT /managed/accounts/{account_id}/recovery-key":     "managed_recovery_key",
	"POST /managed/accounts/{account_id}/premium":         "managed_premium",
	"POST /sync/state":                                    "state_write",

	"POST /managed/accounts/{account_id}/state-permission": "managed_state_permission",
}

// auditState is what one request's handlers and gates add to its entry.
type auditState struct {
	accountID    string
	limiter      *security.RateLimiter
	limiterClass string
	errorClass   string
	outcome      string
	gate         string
	// pendingResetApplied: this request applied the account's held
	// recovery-code reset (TOTP removed, sessions revoked).
	pendingResetApplied bool
	// sessionState: "idle" or "expired" when a sign-out ended a session that
	// was already dead.
	sessionState string
	// operation says which state write the request asked for.
	operation string
	// sessionsEnded are the sessions and device rows this request ended
	// without naming them; each is an entry of its own.
	sessionsEnded []models.SessionsEnded
}

// auditWriter records the status and the error key of a response. It is the
// outermost writer, so it sees what every gate and handler wrote.
type auditWriter struct {
	http.ResponseWriter
	state  auditState
	status int
	body   []byte
}

const auditBodyPeek = 192

func (w *auditWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *auditWriter) Write(payload []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.status >= http.StatusBadRequest && len(w.body) < auditBodyPeek {
		w.body = append(w.body, payload[:min(len(payload), auditBodyPeek-len(w.body))]...)
	}
	return w.ResponseWriter.Write(payload)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *auditWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// errorKey reads the stable key writeError sent: {"error":"<key>"}.
func (w *auditWriter) errorKey() string {
	var payload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(w.body, &payload) != nil {
		return ""
	}
	return payload.Error
}

// auditOf finds the audit writer under any wrapper that exposes Unwrap, or nil
// when the handler runs outside ServeHTTP (a unit test calling it directly).
func auditOf(writer http.ResponseWriter) *auditWriter {
	for writer != nil {
		if found, ok := writer.(*auditWriter); ok {
			return found
		}
		next, ok := writer.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		writer = next.Unwrap()
	}
	return nil
}

func noteAuditAccount(writer http.ResponseWriter, accountID string) {
	if audit := auditOf(writer); audit != nil {
		audit.state.accountID = accountID
	}
}

func noteAuditLimiter(writer http.ResponseWriter, limiter *security.RateLimiter) {
	if audit := auditOf(writer); audit != nil {
		audit.state.limiter = limiter
	}
}

func noteAuditLimiterClass(writer http.ResponseWriter, class string) {
	if audit := auditOf(writer); audit != nil {
		audit.state.limiterClass = class
	}
}

// noteAuditManagedAccount records a bridge request's account id once it passes
// the service's own normalization; a malformed id is never logged.
func noteAuditManagedAccount(writer http.ResponseWriter, raw string) {
	if accountID, err := services.NormalizeManagedAccountID(raw); err == nil {
		noteAuditAccount(writer, accountID)
	}
}

// noteAuditGateRefused marks the 401 about to be written as a token gate's
// refusal; gate is that gate's event name (auditGateBearer and its siblings).
func noteAuditGateRefused(writer http.ResponseWriter, gate string) {
	if audit := auditOf(writer); audit != nil {
		audit.state.gate = gate
	}
}

func noteAuditSessionState(writer http.ResponseWriter, state string) {
	if audit := auditOf(writer); audit != nil {
		audit.state.sessionState = state
	}
}

func noteAuditOperation(writer http.ResponseWriter, operation string) {
	if audit := auditOf(writer); audit != nil {
		audit.state.operation = operation
	}
}

// withPendingResetAudit is the request context with an observer that marks
// this request's entry when a sign-in or forgot-password applies the
// account's held reset, naming the account: the apply strips the second
// factor and ends every session, whatever the request's own outcome.
func withPendingResetAudit(writer http.ResponseWriter, request *http.Request) context.Context {
	return services.WithPendingResetAppliedObserver(request.Context(), func(accountID string) {
		if audit := auditOf(writer); audit != nil {
			audit.state.pendingResetApplied = true
			audit.state.accountID = accountID
		}
	})
}

// noteAuditOutcome replaces the result word for a success that is not a plain
// success (a password check that stops at a second factor).
func noteAuditOutcome(writer http.ResponseWriter, outcome string) {
	if audit := auditOf(writer); audit != nil {
		audit.state.outcome = outcome
	}
}

// internalError answers 500 internal_error and records the error's class for
// the entry. Only the type name is kept: the text of a store error can carry
// SQL or row data.
func internalError(writer http.ResponseWriter, err error) {
	if audit := auditOf(writer); audit != nil {
		audit.state.errorClass = logging.ErrorClass(err)
	}
	writeError(writer, http.StatusInternalServerError, "internal_error")
}

func (s *Server) limiterClassOf(limiter *security.RateLimiter) string {
	switch limiter {
	case nil:
		return ""
	case s.authLimiter:
		return "auth"
	case s.syncLimiter:
		return "sync"
	case s.sessionReadLimiter:
		return "session_read"
	case s.sessionIssueLimiter:
		return "session_issue"
	}
	return "unknown"
}

// auditEvent maps a finished response to an event name and a result; ok is
// false for a response that is not an event. gate is the token gate that wrote
// a 401, empty when none did.
func auditEvent(pattern string, status int, key string, gate string) (event string, result string, ok bool) {
	routeEvent, isRoute := auditRouteEvents[pattern]

	switch {
	case status == http.StatusForbidden && (key == "host_not_allowed" || key == "origin_not_allowed"):
		return key, auditResultRefused, true
	case status == http.StatusTooManyRequests:
		return "rate_limited", auditResultRateLimited, true
	case status == http.StatusUnauthorized && gate != "":
		return gate, auditResultFailure, true
	case status == http.StatusUnauthorized && isStepUpKey(key) && !auditTOTPCodeRoutes[pattern]:
		return "step_up_failure", auditResultFailure, true
	case status == http.StatusInternalServerError:
		// Only a 500 is an error: other 5xx answers are deliberate refusals
		// (not_ready, blob_transfer_busy, a disabled bridge, an unconfigured
		// TOTP key) and fall through to the route failure branch below.
		if isRoute {
			return routeEvent, auditResultError, true
		}
		return "internal_error", auditResultError, true
	case status == http.StatusUnsupportedMediaType,
		!isRoute && (status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge):
		// The content-type gate answers ahead of the route, so its 415 is never
		// the route's own outcome.
		return "input_refused", auditResultRefused, true
	case status == http.StatusUnauthorized && !isRoute:
		// A 401 no token gate wrote, on a route without its own event: the
		// account or session went away between authentication and the work.
		return "unauthorized", auditResultFailure, true
	case !isRoute:
		return "", "", false
	case status >= http.StatusBadRequest:
		return routeEvent, auditResultFailure, true
	}
	return routeEvent, auditResultSuccess, true
}

func isStepUpKey(key string) bool {
	switch key {
	case "invalid_current_password", "totp_invalid_code", "totp_replayed":
		return true
	}
	return false
}

// logSecurityEvent writes the entry for a finished request, if it is an event.
func (s *Server) logSecurityEvent(audit *auditWriter, request *http.Request) {
	status := audit.status
	if status == 0 {
		status = http.StatusOK
	}
	pattern := request.Pattern
	key := audit.errorKey()
	s.logSessionsEnded(audit, request)

	event, result, ok := auditEvent(pattern, status, key, audit.state.gate)
	if !ok {
		return
	}
	if audit.state.outcome != "" && result == auditResultSuccess {
		result = audit.state.outcome
	}

	attrs := []slog.Attr{
		slog.String("event", event),
		slog.String("route", routeKey(pattern)),
		slog.String("result", result),
		slog.Int("status", status),
	}
	if key != "" {
		attrs = append(attrs, slog.String("error_code", key))
	}
	if audit.state.accountID != "" {
		attrs = append(attrs, slog.String("account_id", audit.state.accountID))
	}
	if audit.state.pendingResetApplied {
		attrs = append(attrs, slog.String("pending_reset", "applied"))
	}
	if audit.state.sessionState != "" {
		attrs = append(attrs, slog.String("session_state", audit.state.sessionState))
	}
	if audit.state.operation != "" {
		attrs = append(attrs, slog.String("operation", audit.state.operation))
	}
	if s.logClientIP {
		// The same value the rate limiter keys on: the socket peer, or the
		// forwarded client behind a trusted proxy, an IPv6 address as its /64.
		attrs = append(attrs, slog.String("client_ip", s.clientIPForRateLimit(request)))
	}
	class := audit.state.limiterClass
	if class == "" {
		class = s.limiterClassOf(audit.state.limiter)
	}
	if status == http.StatusTooManyRequests && class != "" {
		attrs = append(attrs, slog.String("limiter_class", class))
	}
	if audit.state.errorClass != "" {
		attrs = append(attrs, slog.String("error_class", audit.state.errorClass))
	}

	level := slog.LevelInfo
	if result != auditResultSuccess {
		level = slog.LevelWarn
	}
	if result == auditResultError {
		level = slog.LevelError
	}
	s.logger.LogAttrs(request.Context(), level, "security_event", attrs...)
}

// logSessionsEnded writes one entry for each device row or session the request
// ended without naming it: the owner sees a signed-out phone, and only this
// entry says why. The reasons are the constants beside models.SessionsEnded.
func (s *Server) logSessionsEnded(audit *auditWriter, request *http.Request) {
	for _, ended := range audit.state.sessionsEnded {
		attrs := []slog.Attr{
			slog.String("event", "sessions_ended"),
			slog.String("route", routeKey(request.Pattern)),
			slog.String("result", auditResultSuccess),
			slog.String("reason", ended.Reason),
			slog.String("account_id", ended.AccountID),
			slog.Int("sessions", ended.Sessions),
		}
		if s.logClientIP {
			attrs = append(attrs, slog.String("client_ip", s.clientIPForRateLimit(request)))
		}
		s.logger.LogAttrs(request.Context(), slog.LevelInfo, "security_event", attrs...)
	}
}

// routeKey is the registered route pattern, or a fixed word for a request that
// no route matched (the pattern text, never the request path).
func routeKey(pattern string) string {
	if pattern == "" {
		return "unrouted"
	}
	return pattern
}
