package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// A refused TOTP challenge names the account whose challenge row was found, so
// an operator can tell guesses against one account from scattered noise. A
// challenge id nobody was issued names no account, and the answer is unchanged.
func TestRefusedTOTPChallengeNamesTheAccount(t *testing.T) {
	var sink bytes.Buffer
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{
		store:              store,
		enableTOTP:         true,
		authRateLimitCount: 50,
		logger:             logging.NewJSONLogger(&sink),
	})
	secret, step := enrollTOTPForLogin(t, handler, "owner@example.com", "198.51.100.1:4000")
	challengeID := loginForChallengeAs(t, handler, "owner@example.com")
	loginEntry := findAuditEntry(auditEntries(t, sink.String()), "login")
	if loginEntry == nil || loginEntry["account_id"] == nil {
		t.Fatalf("expected the login entry to name the account: %s", sink.String())
	}
	accountID := loginEntry["account_id"]

	refuse := func(id, code, wantKey string, wantAccount any) {
		t.Helper()
		sink.Reset()
		recorder := performJSONRequest(t, handler, http.MethodPost, "/auth/totp/challenge",
			map[string]string{"challenge_id": id, "code": code}, "", http.StatusUnauthorized)
		logged := sink.String()
		for _, forbidden := range []string{id, "owner@example.com"} {
			if strings.Contains(logged, forbidden) {
				t.Fatalf("log leaked %q: %s", forbidden, logged)
			}
		}
		if strings.Contains(recorder.Body.String(), "account") {
			t.Fatalf("the refusal body names the account: %s", recorder.Body.String())
		}
		entry := findAuditEntry(auditEntries(t, logged), "totp_challenge")
		if entry == nil {
			t.Fatalf("missing totp_challenge event: %s", logged)
		}
		if entry["error_code"] != wantKey || entry["account_id"] != wantAccount {
			t.Fatalf("want error_code %q and account_id %v: %s", wantKey, wantAccount, logged)
		}
	}

	wrong := security.GenerateTOTPCode(secret, step+500)
	refuse(challengeID, wrong, "totp_invalid_code", accountID)
	refuse(challengeID, security.GenerateTOTPCode(secret, step), "totp_replayed", accountID)
	refuse("no-such-challenge-id", wrong, "totp_challenge_invalid", nil)

	execOnStoreFile(t, dbPath, `UPDATE totp_challenges SET expires_at = ?`, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano))
	refuse(challengeID, wrong, "totp_challenge_invalid", accountID)
}

// Signing out a session that had already idled out or expired still succeeds;
// its entry says so, because nobody was signed in at that moment.
func TestSignOutEntryNamesTheAccountAndADeadSession(t *testing.T) {
	past := func(age time.Duration) string { return time.Now().Add(-age).UTC().Format(time.RFC3339Nano) }
	for _, testCase := range []struct {
		name  string
		query string
		at    string
		want  any
	}{
		{name: "live"},
		{name: "idle", query: `UPDATE sessions SET last_seen_at = ?`, at: past(2 * time.Hour), want: "idle"},
		{name: "expired", query: `UPDATE sessions SET expires_at = ?`, at: past(time.Minute), want: "expired"},
		// The row is deleted before its instants are read, so an unreadable one
		// must not turn the finished logout into an error.
		{name: "unreadable expiry", query: `UPDATE sessions SET expires_at = ?`, at: "not an instant", want: "expired"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			var sink bytes.Buffer
			store, dbPath := newFileBackedTestStore(t)
			store.SetSessionIdleTTL(time.Hour)
			handler := newTestServerWithOptions(t, serverTestOptions{store: store, logger: logging.NewJSONLogger(&sink)})
			owner := registerOwner(t, handler)
			if testCase.query != "" {
				execOnStoreFile(t, dbPath, testCase.query, testCase.at)
			}

			performJSONRequest(t, handler, http.MethodDelete, "/auth/session", nil, owner.SessionToken, http.StatusOK)

			entry := findAuditEntry(auditEntries(t, sink.String()), "session_revoke")
			if entry == nil || entry["result"] != "success" || entry["account_id"] != owner.AccountID {
				t.Fatalf("expected a sign-out entry naming the account: %s", sink.String())
			}
			if entry["session_state"] != testCase.want {
				t.Fatalf("session_state = %v, want %v: %s", entry["session_state"], testCase.want, sink.String())
			}
		})
	}
}

// Input the server refuses to read is an event on every route, under the
// pattern the request matched or would have matched, never with what was sent.
func TestRefusedInputIsLogged(t *testing.T) {
	var sink bytes.Buffer
	handler := newTestServerWithOptions(t, serverTestOptions{logger: logging.NewJSONLogger(&sink)})
	owner := registerOwner(t, handler)
	const marker = "SENT-BY-THE-CALLER"

	for _, testCase := range []struct {
		name, method, path, contentType, body string
		status                                int
		event, result, route, code            string
	}{
		{"malformed json", http.MethodPut, "/sync/blob", "application/json", `{"` + marker, 400, "input_refused", "refused", "PUT /sync/blob", "invalid_json"},
		{"oversize body", http.MethodPost, "/sync/devices", "application/json", `{"device_id":"` + strings.Repeat(marker, 8192) + `"}`, 413, "input_refused", "refused", "POST /sync/devices", "payload_too_large"},
		{"content type", http.MethodPost, "/auth/login", "text/plain", marker, 415, "input_refused", "refused", "POST /auth/login", "unsupported_media_type"},
		{"content type on a path with an id", http.MethodDelete, "/sync/devices/" + marker, "text/plain", marker, 415, "input_refused", "refused", "DELETE /sync/devices/{device_id}", "unsupported_media_type"},
		{"content type without a route", http.MethodPost, "/" + marker, "text/plain", marker, 415, "input_refused", "refused", "unrouted", "unsupported_media_type"},
		{"a route with its own event", http.MethodPost, "/auth/login", "application/json", `{"` + marker, 400, "login", "failure", "POST /auth/login", "invalid_json"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			sink.Reset()
			request := httptest.NewRequest(testCase.method, testCase.path, strings.NewReader(testCase.body))
			request.Header.Set("Content-Type", testCase.contentType)
			request.Header.Set("Authorization", "Bearer "+owner.SessionToken)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != testCase.status {
				t.Fatalf("status %d, want %d: %s", recorder.Code, testCase.status, recorder.Body.String())
			}
			logged := sink.String()
			if strings.Contains(logged, marker) {
				t.Fatalf("log leaked the refused input: %s", logged)
			}
			entry := findAuditEntry(auditEntries(t, logged), testCase.event)
			if entry == nil {
				t.Fatalf("missing %s event: %s", testCase.event, logged)
			}
			if entry["result"] != testCase.result || entry["route"] != testCase.route || entry["error_code"] != testCase.code {
				t.Fatalf("want %s / %s / %s: %s", testCase.result, testCase.route, testCase.code, logged)
			}
		})
	}
}
