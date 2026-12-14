package api

import (
	"net/http"
	"strings"
	"testing"
)

// TestServerManagedRecoveryKeyRequiresAPrecondition: a bridge re-key that
// carries neither expected_phrase_fingerprint_hex nor expect_absent: true
// (omitted, null, or expect_absent false) is refused as 400
// invalid_recovery_package and writes nothing, on an existing managed account
// and on an id nobody holds alike (the refusal precedes the account lookup).
func TestServerManagedRecoveryKeyRequiresAPrecondition(t *testing.T) {
	handler := newTestServer(t)
	sessionToken := provisionManagedAccountWithData(t, handler, "managedacct1234")

	withNull := recoveryKeyBody(strings.Repeat("d", 16), nil)
	withNull["expected_phrase_fingerprint_hex"] = nil
	absentFalse := recoveryKeyBody(strings.Repeat("d", 16), nil)
	absentFalse["expect_absent"] = false

	for _, accountID := range []string{"managedacct1234", "unknownacct1234"} {
		for _, body := range []map[string]any{
			recoveryKeyBody(strings.Repeat("d", 16), nil),
			withNull,
			absentFalse,
		} {
			response := performJSONRequest(t, handler, http.MethodPut, managedRecoveryKeyPath(accountID),
				body, "test-managed-bridge-token", http.StatusBadRequest)
			assertRecoveryKeyError(t, response.Body, "invalid_recovery_package")
		}
	}

	if got := storedRecoveryFingerprint(t, handler, sessionToken); got != strings.Repeat("c", 16) {
		t.Fatalf("expected the refused re-keys to leave the package, got fingerprint %q", got)
	}
}
