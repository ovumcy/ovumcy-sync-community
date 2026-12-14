package api

import (
	"net/http"
	"strings"
	"testing"
)

func expectAbsentRecoveryKeyBody(fingerprint string) map[string]any {
	body := recoveryKeyBody(fingerprint, nil)
	body["expect_absent"] = true
	return body
}

// TestServerManagedRecoveryKeyExpectAbsentIsAFirstPut: with expect_absent the
// bridge put stores a package only while none is stored; over a stored one it
// answers 409 recovery_key_conflict and leaves it, so two racing first puts
// cannot overwrite each other. The committed put's retry is the idempotent 200.
func TestServerManagedRecoveryKeyExpectAbsentIsAFirstPut(t *testing.T) {
	handler := newTestServer(t)
	sessionResponse := performJSONRequest(t, handler, http.MethodPost, "/managed/session",
		map[string]string{"account_id": "managedacct1234", "authorized_at": authorizedNow()}, "test-managed-bridge-token", http.StatusOK)
	var session struct {
		SessionToken string `json:"session_token"`
	}
	decodeResponse(t, sessionResponse.Body.Bytes(), &session)
	path := managedRecoveryKeyPath("managedacct1234")
	first := strings.Repeat("d", 16)

	for attempt := range 2 {
		response := performJSONRequest(t, handler, http.MethodPut, path,
			expectAbsentRecoveryKeyBody(first), "test-managed-bridge-token", http.StatusOK)
		if body := strings.TrimSpace(response.Body.String()); body != `{"status":"recovery_key_replaced"}` {
			t.Fatalf("unexpected first-put body on call %d: %s", attempt+1, body)
		}
	}
	if got := storedRecoveryFingerprint(t, handler, session.SessionToken); got != first {
		t.Fatalf("expected the first put to store %q, got %q", first, got)
	}

	response := performJSONRequest(t, handler, http.MethodPut, path,
		expectAbsentRecoveryKeyBody(strings.Repeat("e", 16)), "test-managed-bridge-token", http.StatusConflict)
	assertRecoveryKeyError(t, response.Body, "recovery_key_conflict")
	if got := storedRecoveryFingerprint(t, handler, session.SessionToken); got != first {
		t.Fatalf("expected the conflict to leave %q, got %q", first, got)
	}

	performJSONRequest(t, handler, http.MethodPut, managedRecoveryKeyPath("unknownacct1234"),
		expectAbsentRecoveryKeyBody(first), "test-managed-bridge-token", http.StatusNotFound)
}

// TestServerManagedRecoveryKeyExpectAbsentExcludesTheFingerprint: the two
// preconditions contradict each other, so a body with both is refused as
// invalid_recovery_package and writes nothing; expect_absent false is no
// precondition, so it is refused too.
func TestServerManagedRecoveryKeyExpectAbsentExcludesTheFingerprint(t *testing.T) {
	handler := newTestServer(t)
	sessionToken := provisionManagedAccountWithData(t, handler, "managedacct1234")
	path := managedRecoveryKeyPath("managedacct1234")

	both := expectAbsentRecoveryKeyBody(strings.Repeat("d", 16))
	both["expected_phrase_fingerprint_hex"] = strings.Repeat("c", 16)
	response := performJSONRequest(t, handler, http.MethodPut, path, both, "test-managed-bridge-token", http.StatusBadRequest)
	assertRecoveryKeyError(t, response.Body, "invalid_recovery_package")
	if got := storedRecoveryFingerprint(t, handler, sessionToken); got != strings.Repeat("c", 16) {
		t.Fatalf("expected the refused body to leave the package, got %q", got)
	}

	unconditional := recoveryKeyBody(strings.Repeat("e", 16), nil)
	unconditional["expect_absent"] = false
	response = performJSONRequest(t, handler, http.MethodPut, path, unconditional, "test-managed-bridge-token", http.StatusBadRequest)
	assertRecoveryKeyError(t, response.Body, "invalid_recovery_package")
	if got := storedRecoveryFingerprint(t, handler, sessionToken); got != strings.Repeat("c", 16) {
		t.Fatalf("expected expect_absent false to leave the package, got %q", got)
	}
}
