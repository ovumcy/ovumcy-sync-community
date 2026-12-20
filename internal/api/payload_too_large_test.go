package api

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func registerForSession(t *testing.T, handler http.Handler, login string) string {
	t.Helper()
	response := performJSONRequest(t, handler, http.MethodPost, "/auth/register", map[string]string{
		"login":    login,
		"password": "correct horse battery staple",
	}, "", http.StatusCreated)
	var payload struct {
		SessionToken string `json:"session_token"`
	}
	decodeResponse(t, response.Body.Bytes(), &payload)
	return payload.SessionToken
}

// An oversize body is a size refusal (413 payload_too_large) on every JSON
// route family: public auth, authenticated blob and re-key, device routes and
// the managed bridge. A malformed body inside the cap stays 400 invalid_json.
func TestOversizeBodyAnswersPayloadTooLargeOnEveryJSONRouteFamily(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{maxBlobBytes: 4, authRateLimitCount: 100, syncRateLimitCount: 100})
	token := registerForSession(t, handler, "owner@example.com")

	huge := []byte(`{"login":"owner@example.com","password":"` + strings.Repeat("a", 64<<10) + `"}`)
	hugeBlob := []byte(`{"ciphertext_base64":"` + strings.Repeat("A", 64<<10) + `"}`)

	for _, route := range []struct {
		name    string
		method  string
		path    string
		body    []byte
		session string
	}{
		{"register", http.MethodPost, "/auth/register", huge, ""},
		{"login", http.MethodPost, "/auth/login", huge, ""},
		{"forgot-password", http.MethodPost, "/auth/forgot-password", huge, ""},
		{"change-password", http.MethodPost, "/auth/change-password", huge, token},
		{"device attach", http.MethodPost, "/sync/devices", huge, token},
		{"blob put", http.MethodPut, "/sync/blob", hugeBlob, token},
		{"rekey put", http.MethodPut, "/sync/rekey", hugeBlob, token},
		{"bridge session", http.MethodPost, "/managed/session", huge, bridgeToken},
	} {
		response := performRawRequest(t, handler, route.method, route.path, route.body, route.session, http.StatusRequestEntityTooLarge)
		var payload map[string]string
		decodeResponse(t, response.Body.Bytes(), &payload)
		if payload["error"] != "payload_too_large" {
			t.Fatalf("%s: error = %q, want payload_too_large", route.name, payload["error"])
		}
	}

	// Inside the cap a malformed body is still invalid_json, so the two
	// answers stay distinguishable.
	response := performRawRequest(t, handler, http.MethodPut, "/sync/blob", []byte(`{"ciphertext_base64":`), token, http.StatusBadRequest)
	var payload map[string]string
	decodeResponse(t, response.Body.Bytes(), &payload)
	if payload["error"] != "invalid_json" {
		t.Fatalf("malformed blob body: error = %q, want invalid_json", payload["error"])
	}
}

// MAX_ACCOUNTS boundary: the last permitted registration succeeds, the next is
// refused 403 account_limit_reached and stores nothing, sign-in of existing
// accounts and managed-bridge mints are unaffected, and managed accounts do
// not count toward the cap.
func TestRegistrationStopsAtMaxAccounts(t *testing.T) {
	store := newTestStore(t, ":memory:")
	handler := newTestServerWithOptions(t, serverTestOptions{store: store, maxAccounts: 2, authRateLimitCount: 100})

	// A managed account exists first; it is not counted.
	mintManagedAt(t, handler, "managedcap001", time.Now().UTC().Add(-time.Hour), http.StatusOK)

	registerForSession(t, handler, "first@example.com")
	registerForSession(t, handler, "second@example.com")

	refused := map[string]string{"login": "third@example.com", "password": "correct horse battery staple"}
	response := performJSONRequest(t, handler, http.MethodPost, "/auth/register", refused, "", http.StatusForbidden)
	var payload map[string]string
	decodeResponse(t, response.Body.Bytes(), &payload)
	if payload["error"] != "account_limit_reached" {
		t.Fatalf("error = %q, want account_limit_reached", payload["error"])
	}

	// At the cap the answer does not depend on whether the login exists, so
	// the refusal reveals nothing about registered logins.
	taken := map[string]string{"login": "first@example.com", "password": "correct horse battery staple"}
	response = performJSONRequest(t, handler, http.MethodPost, "/auth/register", taken, "", http.StatusForbidden)
	payload = map[string]string{}
	decodeResponse(t, response.Body.Bytes(), &payload)
	if payload["error"] != "account_limit_reached" {
		t.Fatalf("taken login at the cap: error = %q, want account_limit_reached", payload["error"])
	}

	// The refusal stored nothing: the login is not taken, so once the cap is
	// lifted it registers.
	open := newTestServerWithOptions(t, serverTestOptions{store: store, authRateLimitCount: 100})
	performJSONRequest(t, open, http.MethodPost, "/auth/register", refused, "", http.StatusCreated)

	// At the cap: existing accounts still sign in and the bridge still mints.
	performJSONRequest(t, handler, http.MethodPost, "/auth/login", map[string]string{
		"login": "first@example.com", "password": "correct horse battery staple",
	}, "", http.StatusOK)
	mintManagedAt(t, handler, "managedcap002", time.Now().UTC().Add(-time.Hour), http.StatusOK)
}

// Unset (zero) keeps registration unlimited, as before.
func TestRegistrationIsUnlimitedWithoutMaxAccounts(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 100})
	for _, login := range []string{"a1@example.com", "a2@example.com", "a3@example.com", "a4@example.com"} {
		registerForSession(t, handler, login)
	}
}
