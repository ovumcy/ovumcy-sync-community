package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Input that means something to a lenient reader but that managed never sends:
// an instant written with JSON escapes, a null body, and a body of blanks JSON
// does not know. A revoke still deletes the sessions, unstamped.
func TestBridgeRefusesOddlyWrittenBodies(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedodd0001"
	authorizedAt := time.Now().UTC().Add(-time.Hour)
	stamp := time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)
	escaped := `\u0032` + stamp[1:]

	for name, check := range map[string]struct{ method, path, body string }{
		"mint, escaped instant":     {http.MethodPost, "/managed/session", `{"account_id":"` + accountID + `","authorized_at":"` + escaped + `"}`},
		"premium, escaped instant":  {http.MethodPost, "/managed/accounts/" + accountID + "/premium", `{"active":true,"as_of":"` + escaped + `"}`},
		"mint, null":                {http.MethodPost, "/managed/session", `null`},
		"premium, null":             {http.MethodPost, "/managed/accounts/" + accountID + "/premium", `null`},
		"recovery key, null":        {http.MethodPut, managedRecoveryKeyPath(accountID), `null`},
		"recovery key, odd blanks":  {http.MethodPut, managedRecoveryKeyPath(accountID), "\u00a0\u2003"},
		"mint, odd blanks around {": {http.MethodPost, "/managed/session", "\u00a0{}"},
	} {
		recorder := sendBridgeRaw(handler, check.method, check.path, check.body, "application/json", bridgeToken)
		requireErrorKey(t, recorder, http.StatusBadRequest, "invalid_json", name)
	}

	for name, body := range map[string]string{
		"escaped instant": `{"as_of":"` + escaped + `"}`,
		"null":            ` null `,
		"odd blanks":      "\u00a0\u2003",
	} {
		token := mintManagedAt(t, handler, accountID, authorizedAt, http.StatusOK)
		recorder := sendBridgeRaw(handler, http.MethodPost, sessionsRevokePath(accountID), body, "application/json", bridgeToken)
		requireErrorKey(t, recorder, http.StatusBadRequest, "invalid_json", "revoke, "+name)
		performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusUnauthorized)
	}
	mintManagedAt(t, handler, accountID, authorizedAt, http.StatusOK)
}

// A Content-Type header that is present but empty is not an absent one: on a
// bridge route it is refused before anything is deleted. Other routes keep
// taking it on a request without a body.
func TestBridgeRefusesAnEmptyContentTypeHeader(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedodd0002"
	token := mintManagedAt(t, handler, accountID, time.Now().UTC().Add(-time.Hour), http.StatusOK)
	send := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+bridgeToken)
		request.Header["Content-Type"] = []string{""}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}

	for _, body := range []string{"", `{}`} {
		requireErrorKey(t, send(http.MethodPost, sessionsRevokePath(accountID), body),
			http.StatusUnsupportedMediaType, "unsupported_media_type", "revoke with body "+body)
		requireErrorKey(t, send(http.MethodDelete, "/managed/accounts/"+accountID, body),
			http.StatusUnsupportedMediaType, "unsupported_media_type", "purge with body "+body)
	}
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusOK)
	if recorder := send(http.MethodGet, "/healthz", ""); recorder.Code != http.StatusOK {
		t.Fatalf("GET /healthz: status %d, want 200", recorder.Code)
	}
}
