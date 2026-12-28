package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

func auditEntries(t *testing.T, raw string) []map[string]any {
	t.Helper()

	var entries []map[string]any
	for _, line := range strings.Split(strings.TrimRight(raw, "\n"), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not one JSON object: %v: %q", err, line)
		}
		entries = append(entries, entry)
	}
	return entries
}

func findAuditEntry(entries []map[string]any, event string) map[string]any {
	for _, entry := range entries {
		if entry["event"] == event {
			return entry
		}
	}
	return nil
}

func TestFailedLoginIsLoggedWithoutCredentialsOrAddress(t *testing.T) {
	var sink bytes.Buffer
	handler := newTestServerWithOptions(t, serverTestOptions{logger: logging.NewJSONLogger(&sink)})

	const (
		login    = "victim.login@example.com"
		password = "Sup3r-secret-pw-91827"
		address  = "203.0.113.77"
		token    = "bearer-token-should-never-appear"
	)
	performJSONRequestWithOptions(t, requestOptions{
		handler:        handler,
		method:         http.MethodPost,
		path:           "/auth/login",
		body:           map[string]string{"login": login, "password": password},
		expectedStatus: http.StatusUnauthorized,
		remoteAddr:     address + ":4444",
		headers:        map[string]string{"Authorization": "Bearer " + token},
	})

	logged := sink.String()
	for _, forbidden := range []string{login, password, address, token, "Authorization", "client_ip"} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("log leaked %q: %s", forbidden, logged)
		}
	}
	entry := findAuditEntry(auditEntries(t, logged), "login")
	if entry == nil {
		t.Fatalf("expected a login event, got %s", logged)
	}
	if entry["result"] != "failure" || entry["route"] != "POST /auth/login" ||
		entry["error_code"] != "invalid_credentials" || entry["status"] != float64(401) {
		t.Fatalf("unexpected login event: %s", logged)
	}
	if timestamp, _ := entry["time"].(string); !strings.HasSuffix(timestamp, "Z") {
		t.Fatalf("expected a UTC timestamp, got %q", timestamp)
	}
}

func TestClientIPIsLoggedOnlyWhenEnabledAsTheLimiterResolvesIt(t *testing.T) {
	const (
		login    = "victim.login@example.com"
		password = "Sup3r-secret-pw-91827"
		token    = "bearer-token-should-never-appear"
	)
	for _, testCase := range []struct {
		name       string
		trusted    []string
		remoteAddr string
		headers    map[string]string
		wantIP     string
		forbidden  string
	}{
		{
			name:       "socket peer",
			remoteAddr: "203.0.113.77:4444",
			wantIP:     "203.0.113.77",
		},
		{
			name:       "forwarded client behind a trusted proxy",
			trusted:    []string{"192.0.2.0/24"},
			remoteAddr: "192.0.2.10:4444",
			headers:    map[string]string{"X-Forwarded-For": "198.51.100.23"},
			wantIP:     "198.51.100.23",
		},
		{
			name:       "forwarded header from an untrusted peer is ignored",
			remoteAddr: "203.0.113.77:4444",
			headers:    map[string]string{"X-Forwarded-For": "198.51.100.23"},
			wantIP:     "203.0.113.77",
			forbidden:  "198.51.100.23",
		},
		{
			name:       "an IPv6 client is its /64",
			remoteAddr: "[2001:db8:1:2:3:4:5:6]:4444",
			wantIP:     "2001:db8:1:2::/64",
			forbidden:  "2001:db8:1:2:3:4:5:6",
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			var sink bytes.Buffer
			handler := newTestServerWithOptions(t, serverTestOptions{
				logger:            logging.NewJSONLogger(&sink),
				logClientIP:       true,
				trustedProxyCIDRs: testCase.trusted,
			})
			headers := map[string]string{"Authorization": "Bearer " + token}
			for key, value := range testCase.headers {
				headers[key] = value
			}
			performJSONRequestWithOptions(t, requestOptions{
				handler:        handler,
				method:         http.MethodPost,
				path:           "/auth/login",
				body:           map[string]string{"login": login, "password": password},
				expectedStatus: http.StatusUnauthorized,
				remoteAddr:     testCase.remoteAddr,
				headers:        headers,
			})

			logged := sink.String()
			for _, forbidden := range []string{login, password, token, "Authorization", testCase.forbidden} {
				if forbidden != "" && strings.Contains(logged, forbidden) {
					t.Fatalf("log leaked %q: %s", forbidden, logged)
				}
			}
			entry := findAuditEntry(auditEntries(t, logged), "login")
			if entry == nil || entry["client_ip"] != testCase.wantIP {
				t.Fatalf("expected client_ip %q on the login event, got %s", testCase.wantIP, logged)
			}
		})
	}
}

func TestSuccessfulLoginAndBadBearerCarryAccountAndNoToken(t *testing.T) {
	var sink bytes.Buffer
	handler := newTestServerWithOptions(t, serverTestOptions{logger: logging.NewJSONLogger(&sink)})

	owner := registerOwner(t, handler)
	performJSONRequest(t, handler, http.MethodPost, "/auth/login",
		map[string]string{"login": "owner@example.com", "password": "correct horse battery staple"}, "", http.StatusOK)
	const badToken = "not-a-real-session-token"
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, badToken, http.StatusUnauthorized)

	logged := sink.String()
	if strings.Contains(logged, badToken) || strings.Contains(logged, owner.SessionToken) ||
		strings.Contains(logged, "correct horse") || strings.Contains(logged, "owner@example.com") {
		t.Fatalf("log leaked a credential: %s", logged)
	}
	entries := auditEntries(t, logged)
	login := findAuditEntry(entries, "login")
	if login == nil || login["result"] != "success" || login["account_id"] != owner.AccountID {
		t.Fatalf("expected a successful login event with the account id, got %s", logged)
	}
	bearer := findAuditEntry(entries, "bearer_invalid")
	if bearer == nil || bearer["result"] != "failure" || bearer["route"] != "GET /auth/session" {
		t.Fatalf("expected a bearer_invalid event, got %s", logged)
	}
}

func TestRateLimitedRequestLogsLimiterClassNotKey(t *testing.T) {
	var sink bytes.Buffer
	handler := newTestServerWithOptions(t, serverTestOptions{
		logger:             logging.NewJSONLogger(&sink),
		authRateLimitCount: 1,
	})

	for _, want := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
		performJSONRequestWithOptions(t, requestOptions{
			handler:        handler,
			method:         http.MethodPost,
			path:           "/auth/login",
			body:           map[string]string{"login": "someone@example.com", "password": "wrong password value"},
			expectedStatus: want,
			remoteAddr:     "198.51.100.9:1234",
		})
	}

	logged := sink.String()
	if strings.Contains(logged, "198.51.100.9") || strings.Contains(logged, "someone@example.com") {
		t.Fatalf("log leaked a rate-limit key part: %s", logged)
	}
	entry := findAuditEntry(auditEntries(t, logged), "rate_limited")
	if entry == nil || entry["limiter_class"] != "auth" || entry["result"] != "rate_limited" {
		t.Fatalf("expected a rate_limited event with limiter class auth, got %s", logged)
	}
}

func TestRefusedGatesAndTokensAreLogged(t *testing.T) {
	var sink bytes.Buffer
	handler := newTestServerWithOptions(t, serverTestOptions{
		logger:             logging.NewJSONLogger(&sink),
		allowedHosts:       []string{"sync.example.org"},
		allowedOrigins:     []string{"https://app.example.org"},
		enableMetrics:      true,
		metricsBearerToken: "metrics-secret-token",
	})

	do := func(method, path, host, origin, bearer string) {
		request := httptest.NewRequest(method, path, nil)
		request.Host = host
		if origin != "" {
			request.Header.Set("Origin", origin)
		}
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	do(http.MethodGet, "/healthz", "evil.example.net", "", "")
	do(http.MethodGet, "/healthz", "sync.example.org", "https://evil.example.net", "")
	do(http.MethodGet, "/metrics", "sync.example.org", "", "wrong-metrics-token")
	do(http.MethodPost, "/managed/session", "sync.example.org", "", "wrong-bridge-token")

	logged := sink.String()
	for _, forbidden := range []string{"wrong-metrics-token", "wrong-bridge-token", "metrics-secret-token", "evil.example.net"} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("log leaked %q: %s", forbidden, logged)
		}
	}
	entries := auditEntries(t, logged)
	for _, event := range []string{"host_not_allowed", "origin_not_allowed", "metrics_token_invalid", "bridge_token_invalid"} {
		if findAuditEntry(entries, event) == nil {
			t.Fatalf("missing %s event in %s", event, logged)
		}
	}
}

func TestInternalErrorLogsTheErrorTypeNotItsText(t *testing.T) {
	var sink bytes.Buffer
	audit := &auditWriter{ResponseWriter: httptest.NewRecorder()}
	server := &Server{logger: logging.NewJSONLogger(&sink)}

	internalError(audit, fmt.Errorf("select * from accounts where login = 'leak@example.com': %w", errors.New("row text leak@example.com")))
	request := httptest.NewRequest(http.MethodGet, "/sync/blob", nil)
	request.Pattern = "GET /sync/blob"
	server.logSecurityEvent(audit, request)

	logged := sink.String()
	if strings.Contains(logged, "leak@example.com") || strings.Contains(logged, "select") {
		t.Fatalf("log leaked error text: %s", logged)
	}
	entry := findAuditEntry(auditEntries(t, logged), "internal_error")
	if entry == nil || entry["error_class"] != "*errors.errorString" || entry["result"] != "error" {
		t.Fatalf("expected an internal_error event with its class, got %s", logged)
	}
}

func TestAuditEventClassification(t *testing.T) {
	for _, testCase := range []struct {
		pattern string
		status  int
		key     string
		gate    string
		event   string
		result  string
		logged  bool
	}{
		{"POST /auth/login", 200, "", "", "login", "success", true},
		{"POST /auth/login", 401, "invalid_credentials", "", "login", "failure", true},
		{"POST /auth/login", 401, "totp_invalid_code", "", "login", "failure", true},
		{"POST /auth/totp/challenge", 401, "totp_invalid_code", "", "totp_challenge", "failure", true},
		{"POST /auth/totp/verify", 401, "totp_invalid_code", "", "totp_enable", "failure", true},
		{"POST /auth/totp/verify", 401, "totp_replayed", "", "totp_enable", "failure", true},
		{"POST /auth/reset-password", 401, "invalid_reset_token", "", "password_reset", "failure", true},
		{"POST /auth/change-password", 401, "invalid_current_password", "", "step_up_failure", "failure", true},
		{"POST /auth/totp/disable", 401, "totp_invalid_code", "", "step_up_failure", "failure", true},
		{"DELETE /account", 401, "totp_replayed", "", "step_up_failure", "failure", true},
		{"DELETE /sync/devices/{device_id}", 401, "invalid_current_password", "", "step_up_failure", "failure", true},
		{"POST /auth/totp/disable", 500, "internal_error", "", "totp_disable", "error", true},
		{"GET /sync/blob", 500, "internal_error", "", "internal_error", "error", true},
		{"GET /sync/blob", 200, "", "", "", "", false},
		{"GET /sync/blob", 404, "blob_not_found", "", "", "", false},
		{"GET /sync/blob", 429, "rate_limited", "", "rate_limited", "rate_limited", true},
		// Only a token gate's refusal is a token event; the status alone is not.
		{"GET /sync/blob", 401, "unauthorized", auditGateBearer, "bearer_invalid", "failure", true},
		{"DELETE /auth/session", 401, "unauthorized", auditGateBearer, "bearer_invalid", "failure", true},
		{"GET /metrics", 401, "unauthorized", auditGateMetrics, "metrics_token_invalid", "failure", true},
		{"POST /managed/session", 401, "unauthorized", auditGateBridge, "bridge_token_invalid", "failure", true},
		{"PUT /sync/blob", 401, "unauthorized", "", "unauthorized", "failure", true},
		{"POST /auth/totp/enroll", 401, "unauthorized", "", "totp_enroll_start", "failure", true},
		{"", 403, "host_not_allowed", "", "host_not_allowed", "refused", true},
	} {
		event, result, ok := auditEvent(testCase.pattern, testCase.status, testCase.key, testCase.gate)
		if event != testCase.event || result != testCase.result || ok != testCase.logged {
			t.Fatalf("%+v: got %q %q %v", testCase, event, result, ok)
		}
	}
}

func TestAuditWriterAndLimiterClasses(t *testing.T) {
	handler := newTestServer(t).(*Server)
	if handler.limiterClassOf(handler.authLimiter) != "auth" ||
		handler.limiterClassOf(handler.syncLimiter) != "sync" ||
		handler.limiterClassOf(handler.sessionReadLimiter) != "session_read" ||
		handler.limiterClassOf(handler.sessionIssueLimiter) != "session_issue" ||
		handler.limiterClassOf(nil) != "" {
		t.Fatal("limiter class names are wrong")
	}
	if handler.limiterClassOf(security.NewRateLimiter(1, time.Minute)) != "unknown" {
		t.Fatal("a foreign limiter must read as unknown")
	}

	var sink bytes.Buffer
	handler.logger = logging.NewJSONLogger(&sink)
	inner := httptest.NewRecorder()
	audit := &auditWriter{ResponseWriter: inner}
	if audit.Unwrap() != http.ResponseWriter(inner) {
		t.Fatal("Unwrap must return the wrapped writer")
	}
	if audit.errorKey() != "" {
		t.Fatal("no body means no error key")
	}
	_, _ = audit.Write([]byte("not json"))
	if audit.errorKey() != "" {
		t.Fatal("a non-JSON body has no error key")
	}
	noteAuditLimiterClass(audit, limiterClassTOTPBudget)
	audit.status = http.StatusTooManyRequests
	audit.body = []byte(`{"error":"rate_limited"}`)
	request := httptest.NewRequest(http.MethodPost, "/auth/totp/challenge", nil)
	request.Pattern = "POST /auth/totp/challenge"
	handler.logSecurityEvent(audit, request)
	entry := findAuditEntry(auditEntries(t, sink.String()), "rate_limited")
	if entry == nil || entry["limiter_class"] != "totp_budget" {
		t.Fatalf("expected the totp_budget class, got %s", sink.String())
	}

	// A response with no explicit status is a 200, and a handler outside
	// ServeHTTP has no audit writer to note into.
	sink.Reset()
	plain := &auditWriter{ResponseWriter: httptest.NewRecorder()}
	handler.logSecurityEvent(plain, request)
	if findAuditEntry(auditEntries(t, sink.String()), "totp_challenge") == nil {
		t.Fatalf("expected a success event, got %s", sink.String())
	}
	noteAuditAccount(httptest.NewRecorder(), "x")
}

func TestPanicIsNotedOnTheAuditEntry(t *testing.T) {
	var sink bytes.Buffer
	handler := newTestServerWithOptions(t, serverTestOptions{logger: logging.NewJSONLogger(&sink)}).(*Server)
	handler.mux.HandleFunc("GET /boom/{id}", func(http.ResponseWriter, *http.Request) { panic("boom") })
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/boom/acct-in-path", nil))

	entries := auditEntries(t, sink.String())
	entry := findAuditEntry(entries, "internal_error")
	if entry == nil || entry["error_class"] != "panic:string" || findAuditEntryByMsg(entries, "recovered_panic") == nil {
		t.Fatalf("expected a recovered_panic entry and an internal_error event, got %s", sink.String())
	}
	// The panic entry names the matched route pattern, never the request path,
	// whose segments are caller-chosen and can hold ids.
	if panicked := findAuditEntryByMsg(entries, "recovered_panic"); panicked["route"] != "GET /boom/{id}" {
		t.Fatalf("expected the route pattern on the recovered_panic entry, got %s", sink.String())
	}
	if strings.Contains(sink.String(), "acct-in-path") {
		t.Fatalf("the request path reached the log: %s", sink.String())
	}
}

func findAuditEntryByMsg(entries []map[string]any, msg string) map[string]any {
	for _, entry := range entries {
		if entry["msg"] == msg {
			return entry
		}
	}
	return nil
}

func TestEveryRouteEventKeyNamesARegisteredRoute(t *testing.T) {
	handler := newTestServer(t).(*Server)
	registered := map[string]bool{}
	for key := range auditRouteEvents {
		registered[key] = false
	}
	// Probe each registered pattern through the mux: a pattern the mux does
	// not know would never match request.Pattern and its event would be dead.
	for key := range auditRouteEvents {
		method, path, _ := strings.Cut(key, " ")
		path = strings.ReplaceAll(path, "{account_id}", "x")
		request := httptest.NewRequest(method, path, nil)
		_, pattern := handler.mux.Handler(request)
		registered[key] = pattern == key
	}
	for key, ok := range registered {
		if !ok {
			t.Fatalf("auditRouteEvents key %q matches no registered route", key)
		}
	}
}

// A 401 that no session check wrote is never bearer_invalid: a wrong password,
// a wrong step-up password, an invalid reset token and a wrong enrollment code
// each log their own event, and none of them logs the secret it carried.
func TestNonBearerUnauthorizedIsNotBearerInvalid(t *testing.T) {
	var sink bytes.Buffer
	handler := newTestServerWithOptions(t, serverTestOptions{logger: logging.NewJSONLogger(&sink), enableTOTP: true})
	const (
		login      = "audit.owner@example.com"
		wrongPass  = "wrong-password-value-5521"
		resetToken = "not-a-real-reset-token-7731"
	)
	token := registerAccountFrom(t, handler, login, "198.51.100.40:1000")

	enrollResp := performJSONRequest(t, handler, http.MethodPost, "/auth/totp/enroll",
		map[string]string{"current_password": totpTestPassword}, token, http.StatusOK)
	var enrollBody struct {
		SecretBase32 string `json:"secret_base32"`
	}
	decodeResponse(t, enrollResp.Body.Bytes(), &enrollBody)
	secret, err := security.DecodeTOTPSecretBase32(enrollBody.SecretBase32)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	step := time.Now().Unix() / security.TOTPStepSeconds
	accepted := map[string]bool{}
	for delta := int64(-2); delta <= 2; delta++ {
		accepted[security.GenerateTOTPCode(secret, step+delta)] = true
	}
	wrongCode := "000000"
	for code := 0; accepted[wrongCode]; code++ {
		wrongCode = fmt.Sprintf("%06d", code)
	}

	sink.Reset()
	performJSONRequest(t, handler, http.MethodPost, "/auth/login",
		map[string]string{"login": login, "password": wrongPass}, "", http.StatusUnauthorized)
	performJSONRequest(t, handler, http.MethodPost, "/auth/change-password",
		map[string]string{"current_password": wrongPass, "new_password": "another long password 1"}, token, http.StatusUnauthorized)
	performJSONRequest(t, handler, http.MethodPost, "/auth/reset-password",
		map[string]string{"reset_token": resetToken, "new_password": "another long password 2"}, "", http.StatusUnauthorized)
	performJSONRequest(t, handler, http.MethodPost, "/auth/totp/verify",
		map[string]string{"code": wrongCode}, token, http.StatusUnauthorized)
	performJSONRequest(t, handler, http.MethodDelete, "/auth/session", nil, "not-a-session-token", http.StatusUnauthorized)

	logged := sink.String()
	for _, forbidden := range []string{login, wrongPass, resetToken, wrongCode, token, enrollBody.SecretBase32} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("log leaked %q: %s", forbidden, logged)
		}
	}
	entries := auditEntries(t, logged)
	var bearer []map[string]any
	for _, entry := range entries {
		if entry["event"] == "bearer_invalid" {
			bearer = append(bearer, entry)
		}
	}
	if len(bearer) != 1 || bearer[0]["route"] != "DELETE /auth/session" {
		t.Fatalf("expected one bearer_invalid, from the logout's session check, got %s", logged)
	}
	for _, want := range []struct{ event, route, key string }{
		{"login", "POST /auth/login", "invalid_credentials"},
		{"step_up_failure", "POST /auth/change-password", "invalid_current_password"},
		{"password_reset", "POST /auth/reset-password", "invalid_reset_token"},
		{"totp_enable", "POST /auth/totp/verify", "totp_invalid_code"},
	} {
		entry := findAuditEntry(entries, want.event)
		if entry == nil || entry["route"] != want.route || entry["error_code"] != want.key || entry["result"] != "failure" {
			t.Fatalf("expected a %s failure on %s with %s, got %s", want.event, want.route, want.key, logged)
		}
	}
}

// Every bridge route's entry names the account it acted on, in the form the
// service stores it; an id the service would refuse is not logged.
func TestBridgeEntriesCarryTheNormalizedAccountID(t *testing.T) {
	var sink bytes.Buffer
	handler := newTestServerWithOptions(t, serverTestOptions{logger: logging.NewJSONLogger(&sink)})
	const (
		rawID  = "ManagedAudit1234"
		wantID = "managedaudit1234"
		bridge = "test-managed-bridge-token"
	)
	stamp := authorizedNow()
	for _, call := range []struct{ method, path, body string }{
		{http.MethodPost, "/managed/session", `{"account_id":"` + rawID + `","authorized_at":"` + stamp + `"}`},
		{http.MethodPut, "/managed/accounts/" + rawID + "/recovery-key", `{}`},
		{http.MethodPost, "/managed/accounts/" + rawID + "/state-permission", `{}`},
		{http.MethodPost, "/managed/accounts/" + rawID + "/premium", `{"active":false,"as_of":"` + stamp + `"}`},
		{http.MethodPost, "/managed/accounts/" + rawID + "/sessions/revoke", `{"as_of":"` + stamp + `"}`},
		{http.MethodDelete, "/managed/accounts/" + rawID, ""},
	} {
		contentType := "application/json"
		if call.body == "" {
			contentType = ""
		}
		sendBridgeRaw(handler, call.method, call.path, call.body, contentType, bridge)
	}
	sendBridgeRaw(handler, http.MethodDelete, "/managed/accounts/bad!", "", "", bridge)

	entries := auditEntries(t, sink.String())
	for _, event := range []string{"managed_session", "managed_recovery_key", "managed_state_permission", "managed_premium", "session_revoke", "managed_account_purge"} {
		entry := findAuditEntry(entries, event)
		if entry == nil || entry["account_id"] != wantID {
			t.Fatalf("expected %s to carry account_id %q, got %s", event, wantID, sink.String())
		}
	}
	for _, entry := range entries {
		if entry["event"] == "managed_account_purge" && entry["error_code"] == "invalid_managed_account" {
			if _, present := entry["account_id"]; present {
				t.Fatalf("a refused id was logged: %s", sink.String())
			}
			return
		}
	}
	t.Fatalf("expected the refused purge to be logged, got %s", sink.String())
}
