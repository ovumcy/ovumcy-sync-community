package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
)

func mintManagedSession(t *testing.T, handler http.Handler, body map[string]any) (token string, storedFingerprint *string) {
	t.Helper()
	if _, stamped := body["authorized_at"]; !stamped {
		body["authorized_at"] = authorizedNow()
	}
	response := performJSONRequest(t, handler, http.MethodPost, "/managed/session", body, "test-managed-bridge-token", http.StatusOK)
	var session struct {
		SessionToken         string  `json:"session_token"`
		PhraseFingerprintHex *string `json:"phrase_fingerprint_hex"`
	}
	decodeResponse(t, response.Body.Bytes(), &session)
	if session.SessionToken == "" {
		t.Fatal("expected a managed session token")
	}
	return session.SessionToken, session.PhraseFingerprintHex
}

// MNG-70: after a lapse erase, a device still holding a revoked phrase must
// not store its package first. ovumcy-managed binds the current fingerprint
// to the mint; a first package with another one is refused.
func TestManagedFirstRecoveryKeyHonoursTheMintedFingerprint(t *testing.T) {
	store := newTestStore(t, ":memory:")
	handler := newTestServerWithOptions(t, serverTestOptions{store: store})
	const accountID = "managedacct7070"
	current := strings.Repeat("e", 16)
	stale := strings.Repeat("c", 16)

	token, stored := mintManagedSession(t, handler, map[string]any{
		"account_id": accountID, "expected_phrase_fingerprint_hex": strings.ToUpper(current),
	})
	if stored != nil {
		t.Fatalf("no package stored yet, got phrase_fingerprint_hex %q", *stored)
	}

	response := performJSONRequest(t, handler, http.MethodPut, "/sync/recovery-key",
		recoveryKeyBody(stale, nil), token, http.StatusConflict)
	expectErrorKey(t, response.Body.Bytes(), "recovery_key_conflict")
	if _, err := store.GetRecoveryKeyPackage(context.Background(), accountID); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("a refused first put must store nothing, got %v", err)
	}

	performJSONRequest(t, handler, http.MethodPut, "/sync/recovery-key",
		recoveryKeyBody(current, nil), token, http.StatusOK)

	_, stored = mintManagedSession(t, handler, map[string]any{"account_id": accountID})
	if stored == nil || *stored != current {
		t.Fatalf("expected the mint to report the stored fingerprint %q, got %v", current, stored)
	}
}

func TestManagedFirstRekeyHonoursTheMintedFingerprint(t *testing.T) {
	handler := newTestServer(t)
	token, _ := mintManagedSession(t, handler, map[string]any{
		"account_id": "managedacct7073", "expected_phrase_fingerprint_hex": strings.Repeat("e", 16),
	})
	base := time.Now().UTC().UnixMilli()
	response := performJSONRequest(t, handler, http.MethodPut, "/sync/rekey",
		rekeyBody(strings.Repeat("c", 16), base, "stale", 0, nil), token, http.StatusConflict)
	expectErrorKey(t, response.Body.Bytes(), "recovery_key_conflict")
	performJSONRequest(t, handler, http.MethodGet, "/sync/blob", nil, token, http.StatusNotFound)
	performJSONRequest(t, handler, http.MethodPut, "/sync/rekey",
		rekeyBody(strings.Repeat("e", 16), base, "current", 0, nil), token, http.StatusOK)
}

func TestManagedSessionWithoutExpectedFingerprintKeepsTodaysFirstPut(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{})
	token, _ := mintManagedSession(t, handler, map[string]any{"account_id": "managedacct7071", "expected_phrase_fingerprint_hex": nil})
	performJSONRequest(t, handler, http.MethodPut, "/sync/recovery-key",
		recoveryKeyBody(strings.Repeat("c", 16), nil), token, http.StatusOK)
}

func TestManagedSessionRefusesAMalformedExpectedFingerprint(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{})
	for _, bad := range []string{"", "abc", strings.Repeat("g", 16), strings.Repeat("a", 17)} {
		response := performJSONRequest(t, handler, http.MethodPost, "/managed/session",
			map[string]any{"account_id": "managedacct7072", "authorized_at": authorizedNow(), "expected_phrase_fingerprint_hex": bad},
			"test-managed-bridge-token", http.StatusBadRequest)
		expectErrorKey(t, response.Body.Bytes(), "invalid_recovery_package")
	}
}
