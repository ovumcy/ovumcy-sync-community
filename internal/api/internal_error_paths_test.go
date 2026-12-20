package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Each test drops the one table its route reads (dropTable, server_test.go),
// so the storage error must surface as a clean 500 internal_error rather than
// a refusal key or a leaked message.

func TestForgotPasswordStoreFailureIsInternal(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{store: store})
	owner := registerOwner(t, handler)
	dropTable(t, dbPath, "password_reset_tokens")

	response := performJSONRequest(t, handler, http.MethodPost, "/auth/forgot-password",
		map[string]string{"login": "owner@example.com", "recovery_code": owner.RecoveryCode}, "", http.StatusInternalServerError)
	expectErrorKey(t, response.Body.Bytes(), "internal_error")
}

func TestResetPasswordStoreFailureIsInternal(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{store: store})
	owner := registerOwner(t, handler)
	forgot := performJSONRequest(t, handler, http.MethodPost, "/auth/forgot-password",
		map[string]string{"login": "owner@example.com", "recovery_code": owner.RecoveryCode}, "", http.StatusOK)
	var payload forgotPayload
	decodeResponse(t, forgot.Body.Bytes(), &payload)
	dropTable(t, dbPath, "password_reset_tokens")

	response := performJSONRequest(t, handler, http.MethodPost, "/auth/reset-password",
		map[string]string{"reset_token": payload.ResetToken, "new_password": "a different long passphrase"}, "", http.StatusInternalServerError)
	expectErrorKey(t, response.Body.Bytes(), "internal_error")
}

func TestListDevicesStoreFailureIsInternal(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{store: store})
	token := registerOwner(t, handler).SessionToken
	dropTable(t, dbPath, "devices")

	response := performJSONRequest(t, handler, http.MethodGet, "/sync/devices", nil, token, http.StatusInternalServerError)
	expectErrorKey(t, response.Body.Bytes(), "internal_error")
}

func TestGetRecoveryKeyStoreFailureIsInternal(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{store: store})
	token := registerOwner(t, handler).SessionToken
	dropTable(t, dbPath, "recovery_key_packages")

	response := performJSONRequest(t, handler, http.MethodGet, "/sync/recovery-key", nil, token, http.StatusInternalServerError)
	expectErrorKey(t, response.Body.Bytes(), "internal_error")
}

// A wrapper chain that ends in a nil writer, with no audit writer anywhere in
// it, has nothing to note into.
func TestAuditOfReturnsNilWhenTheWrapperChainEndsWithoutAnAuditWriter(t *testing.T) {
	if got := auditOf(&recoveryWriter{}); got != nil {
		t.Fatalf("expected no audit writer, got %#v", got)
	}
	if got := auditOf(&recoveryWriter{ResponseWriter: httptest.NewRecorder()}); got != nil {
		t.Fatalf("expected no audit writer under a recorder, got %#v", got)
	}
}
