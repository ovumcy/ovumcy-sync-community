package api

import (
	"bytes"
	"database/sql"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

func newPendingResetAuditServer(t *testing.T) (http.Handler, *bytes.Buffer, string) {
	t.Helper()
	var sink bytes.Buffer
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{
		store:               store,
		logger:              logging.NewJSONLogger(&sink),
		authRateLimitCount:  100,
		authRateLimitWindow: 15 * time.Minute,
		syncRateLimitCount:  100,
		syncRateLimitWindow: time.Minute,
		enableTOTP:          true,
	})
	return handler, &sink, dbPath
}

func holdResetOverHTTP(t *testing.T, handler http.Handler, recoveryCode string) {
	t.Helper()
	resetToken := forgotForTOTPOwner(t, handler, recoveryCode)
	performJSONRequest(t, handler, http.MethodPost, "/auth/reset-password",
		map[string]string{"reset_token": resetToken, "new_password": "a brand new held password"}, "", http.StatusOK)
}

func accountIDOf(t *testing.T, handler http.Handler, token string) string {
	t.Helper()
	response := performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusOK)
	var body struct {
		AccountID string `json:"account_id"`
	}
	decodeResponse(t, response.Body.Bytes(), &body)
	if body.AccountID == "" {
		t.Fatalf("session read named no account: %s", response.Body.String())
	}
	return body.AccountID
}

func execOnStoreFile(t *testing.T, dbPath string, query string, args ...any) {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := raw.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
		t.Fatalf("configure raw sqlite: %v", err)
	}
	if _, err := raw.Exec(query, args...); err != nil {
		t.Fatalf("exec: %v", err)
	}
}

// A held reset is logged as password_reset with result reset_pending and the
// account it holds; the cancel is its own event with the account.
func TestHeldResetAndItsCancelAreSecurityEvents(t *testing.T) {
	handler, sink, _ := newPendingResetAuditServer(t)
	token, secret, nextStep, recoveryCode := enrollOwnerWithRecoveryCode(t, handler)
	accountID := accountIDOf(t, handler, token)
	holdResetOverHTTP(t, handler, recoveryCode)

	performJSONRequest(t, handler, http.MethodDelete, "/account/pending-reset", map[string]string{
		"current_password": totpTestPassword,
		"code":             security.GenerateTOTPCode(secret, nextStep),
	}, token, http.StatusOK)

	entries := auditEntries(t, sink.String())
	held := findAuditEntry(entries, "password_reset")
	if held == nil || held["result"] != "reset_pending" || held["account_id"] != accountID {
		t.Fatalf("want a password_reset reset_pending event naming the account, got %s", sink.String())
	}
	cancel := findAuditEntry(entries, "password_reset_cancel")
	if cancel == nil || cancel["result"] != "success" || cancel["account_id"] != accountID {
		t.Fatalf("want a password_reset_cancel success event naming the account, got %s", sink.String())
	}
}

// A wrong code on the reset is the route's own failure, not a step-up
// failure, and names the account whose recovery code the caller proved.
func TestWrongCodeOnResetIsAPasswordResetFailureNamingTheAccount(t *testing.T) {
	handler, sink, _ := newPendingResetAuditServer(t)
	token, secret, nextStep, recoveryCode := enrollOwnerWithRecoveryCode(t, handler)
	accountID := accountIDOf(t, handler, token)
	resetToken := forgotForTOTPOwner(t, handler, recoveryCode)

	valid := security.GenerateTOTPCode(secret, nextStep)
	wrong := string(rune('0'+(valid[0]-'0'+1)%10)) + valid[1:]
	performJSONRequest(t, handler, http.MethodPost, "/auth/reset-password", map[string]string{
		"reset_token": resetToken, "new_password": "a brand new password here", "code": wrong,
	}, "", http.StatusUnauthorized)

	entries := auditEntries(t, sink.String())
	if findAuditEntry(entries, "step_up_failure") != nil {
		t.Fatalf("a reset code is not a step-up: %s", sink.String())
	}
	failed := findAuditEntry(entries, "password_reset")
	if failed == nil || failed["result"] != "failure" || failed["account_id"] != accountID {
		t.Fatalf("want a password_reset failure naming the account, got %s", sink.String())
	}
}

// A sign-in that applies a due held reset marks its entry, whatever the
// sign-in's own outcome, and names the account the apply stripped.
func TestAppliedHeldResetIsMarkedOnTheSignInEntry(t *testing.T) {
	handler, sink, dbPath := newPendingResetAuditServer(t)
	token, _, _, recoveryCode := enrollOwnerWithRecoveryCode(t, handler)
	accountID := accountIDOf(t, handler, token)
	holdResetOverHTTP(t, handler, recoveryCode)
	execOnStoreFile(t, dbPath, `UPDATE pending_password_resets SET effective_at = ? WHERE account_id = ?`,
		time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano), accountID)
	sink.Reset()

	performJSONRequest(t, handler, http.MethodPost, "/auth/login",
		map[string]string{"login": "owner@example.com", "password": "a brand new held password"}, "", http.StatusOK)

	login := findAuditEntry(auditEntries(t, sink.String()), "login")
	if login == nil || login["pending_reset"] != "applied" || login["account_id"] != accountID {
		t.Fatalf("want the login entry marked pending_reset=applied with the account, got %s", sink.String())
	}
	if strings.Contains(sink.String(), "brand new held password") {
		t.Fatalf("log leaked the password: %s", sink.String())
	}
}
