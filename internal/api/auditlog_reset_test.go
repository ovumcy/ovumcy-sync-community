package api

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
)

// Only a 500 is an error event: a deliberate 5xx refusal is not logged at
// ERROR. Off a listed route (readyz) it is no event at all; on a listed route
// it is that route's failure.
func TestAuditEventTreatsOnlyA500AsAnError(t *testing.T) {
	if _, _, ok := auditEvent("GET /readyz", http.StatusServiceUnavailable, "not_ready", ""); ok {
		t.Fatal("a 503 not_ready on an unlisted route must not be an event")
	}
	event, result, ok := auditEvent("POST /auth/login", http.StatusServiceUnavailable, "totp_not_configured", "")
	if !ok || event != "login" || result != auditResultFailure {
		t.Fatalf("expected a login failure, got %q %q %v", event, result, ok)
	}
	event, result, ok = auditEvent("GET /readyz", http.StatusInternalServerError, "internal_error", "")
	if !ok || event != "internal_error" || result != auditResultError {
		t.Fatalf("expected an internal_error event, got %q %q %v", event, result, ok)
	}
}

// The forgot- and reset-password successes name the account they hit, so an
// operator can tell which account a recovery-code takeover reached, and the
// id stays out of the response bodies.
func TestPasswordResetEventsCarryTheAccountID(t *testing.T) {
	var sink bytes.Buffer
	handler := newTestServerWithOptions(t, serverTestOptions{logger: logging.NewJSONLogger(&sink)})
	owner := registerOwner(t, handler)

	forgot := performJSONRequest(t, handler, http.MethodPost, "/auth/forgot-password",
		map[string]string{"login": "owner@example.com", "recovery_code": owner.RecoveryCode}, "", http.StatusOK)
	var payload forgotPayload
	decodeResponse(t, forgot.Body.Bytes(), &payload)
	reset := performJSONRequest(t, handler, http.MethodPost, "/auth/reset-password",
		map[string]string{"reset_token": payload.ResetToken, "new_password": "a different long passphrase"}, "", http.StatusOK)

	for _, body := range [][]byte{forgot.Body.Bytes(), reset.Body.Bytes()} {
		if strings.Contains(string(body), "account_id") || strings.Contains(string(body), owner.AccountID) {
			t.Fatalf("response body carries the account id: %s", body)
		}
	}
	entries := auditEntries(t, sink.String())
	for _, event := range []string{"password_reset_request", "password_reset"} {
		entry := findAuditEntry(entries, event)
		if entry == nil || entry["result"] != auditResultSuccess || entry["account_id"] != owner.AccountID {
			t.Fatalf("expected a %s success naming the account, got %s", event, sink.String())
		}
	}
}
