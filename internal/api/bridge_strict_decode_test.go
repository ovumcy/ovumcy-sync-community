package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sendBridgeRaw(handler http.Handler, method, path, body, contentType, token string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func requireErrorKey(t *testing.T, recorder *httptest.ResponseRecorder, status int, key string, context string) {
	t.Helper()
	if recorder.Code != status {
		t.Fatalf("%s: status %d, want %d (body %s)", context, recorder.Code, status, recorder.Body.String())
	}
	var payload map[string]string
	decodeResponse(t, recorder.Body.Bytes(), &payload)
	if payload["error"] != key {
		t.Fatalf("%s: error = %q, want %q", context, payload["error"], key)
	}
}

// G4 + G8: a non-JSON content type is refused 415 ahead of the bridge-token
// check on every bridge route, with or without a body, so nothing is deleted.
func TestBridgeRefusesANonJSONContentTypeBeforeTheTokenCheck(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedstrict01"
	token := mintManagedAt(t, handler, accountID, time.Now().UTC().Add(-time.Hour), http.StatusOK)

	routes := []struct{ method, path string }{
		{http.MethodPost, sessionsRevokePath(accountID)},
		{http.MethodDelete, "/managed/accounts/" + accountID},
		{http.MethodPost, "/managed/session"},
		{http.MethodPost, "/managed/accounts/" + accountID + "/premium"},
		{http.MethodPut, managedRecoveryKeyPath(accountID)},
	}
	for _, route := range routes {
		for _, bearer := range []string{bridgeToken, "wrong-bridge-token", ""} {
			for _, body := range []string{"", `{}`} {
				recorder := sendBridgeRaw(handler, route.method, route.path, body, "text/plain", bearer)
				requireErrorKey(t, recorder, http.StatusUnsupportedMediaType, "unsupported_media_type",
					route.method+" "+route.path+" body "+body+" bearer "+bearer)
			}
		}
	}
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusOK)

	// A bodiless call with no content type still reaches the route.
	recorder := sendBridgeRaw(handler, http.MethodPost, sessionsRevokePath(accountID), "", "", bridgeToken)
	requireErrorKey(t, recorder, http.StatusBadRequest, "invalid_managed_instant", "bodiless revoke")
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusUnauthorized)
}

// G8 stays bridge-only: a bodiless non-bridge request is not refused for its
// content type.
func TestNonBridgeBodilessRequestKeepsTheContentTypeExemption(t *testing.T) {
	handler := newTestServer(t)
	recorder := sendBridgeRaw(handler, http.MethodGet, "/healthz", "", "text/plain", "")
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /healthz with text/plain: status %d, want 200", recorder.Code)
	}
}

// strictInstantCases are RFC 3339 spellings Go's parser accepts but the bridge
// contract does not: a comma decimal separator, or an empty fraction.
func strictInstantCases(at time.Time) []string {
	base := at.UTC().Format("2006-01-02T15:04:05")
	return []string{base + ",5Z", base + ".Z", base + "z", strings.Replace(base, "T", "t", 1) + "Z", base + "+24:00"}
}

// G6: a mint whose authorized_at is not strict RFC 3339 is refused before any
// write.
func TestManagedMintRefusesANonStrictAuthorizedAt(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedstrict02"
	for _, instant := range strictInstantCases(time.Now().Add(-time.Hour)) {
		body := `{"account_id":"` + accountID + `","authorized_at":"` + instant + `"}`
		recorder := sendBridgeRaw(handler, http.MethodPost, "/managed/session", body, "application/json", bridgeToken)
		requireErrorKey(t, recorder, http.StatusBadRequest, "invalid_json", "mint "+instant)
	}
	performJSONRequest(t, handler, http.MethodPut, managedRecoveryKeyPath(accountID),
		expectAbsentRecoveryKeyBody(strings.Repeat("d", 16)), bridgeToken, http.StatusNotFound)

	// A numeric offset is strict RFC 3339 and still mints.
	offset := time.Now().Add(-time.Hour).In(time.FixedZone("", 2*3600)).Format(time.RFC3339Nano)
	body := `{"account_id":"` + accountID + `","authorized_at":"` + offset + `"}`
	recorder := sendBridgeRaw(handler, http.MethodPost, "/managed/session", body, "application/json", bridgeToken)
	if recorder.Code != http.StatusOK {
		t.Fatalf("mint with offset %s: status %d, body %s", offset, recorder.Code, recorder.Body.String())
	}
}

// G6: a revoke whose as_of is not strict RFC 3339 deletes the sessions
// unstamped and answers invalid_json.
func TestManagedRevokeWithANonStrictAsOfDeletesUnstamped(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedstrict03"
	authorizedAt := time.Now().UTC().Add(-time.Hour)
	for _, instant := range strictInstantCases(time.Now().Add(-time.Second)) {
		token := mintManagedAt(t, handler, accountID, authorizedAt, http.StatusOK)
		recorder := sendBridgeRaw(handler, http.MethodPost, sessionsRevokePath(accountID),
			`{"as_of":"`+instant+`"}`, "application/json", bridgeToken)
		requireErrorKey(t, recorder, http.StatusBadRequest, "invalid_json", "revoke "+instant)
		performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusUnauthorized)
	}
	mintManagedAt(t, handler, accountID, authorizedAt, http.StatusOK)
}

// G6: the premium signal's as_of is held to the same format.
func TestManagedPremiumRefusesANonStrictAsOf(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedstrict04"
	mintManagedAt(t, handler, accountID, time.Now().UTC().Add(-time.Hour), http.StatusOK)
	for _, instant := range strictInstantCases(time.Now().Add(-time.Second)) {
		recorder := sendBridgeRaw(handler, http.MethodPost, "/managed/accounts/"+accountID+"/premium",
			`{"active":false,"as_of":"`+instant+`"}`, "application/json", bridgeToken)
		requireErrorKey(t, recorder, http.StatusBadRequest, "invalid_json", "premium "+instant)
	}
}

// G7: bridge bodies match keys exactly; a case-folded or repeated key is a
// malformed body, and on the revoke it still deletes the sessions unstamped.
func TestBridgeBodiesMatchKeysExactly(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedstrict05"
	authorizedAt := time.Now().UTC().Add(-time.Hour)
	stamp := time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)
	for _, body := range []string{
		`{"AS_OF":"` + stamp + `"}`,
		`{"As_Of":"` + stamp + `"}`,
		`{"as_of":"` + stamp + `","as_of":"` + stamp + `"}`,
	} {
		token := mintManagedAt(t, handler, accountID, authorizedAt, http.StatusOK)
		recorder := sendBridgeRaw(handler, http.MethodPost, sessionsRevokePath(accountID), body, "application/json", bridgeToken)
		requireErrorKey(t, recorder, http.StatusBadRequest, "invalid_json", "revoke "+body)
		performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusUnauthorized)
	}
	mintManagedAt(t, handler, accountID, authorizedAt, http.StatusOK)

	authorized := authorizedAt.Format(time.RFC3339Nano)
	for _, check := range []struct{ method, path, body string }{
		{http.MethodPost, "/managed/session", `{"ACCOUNT_ID":"` + accountID + `","authorized_at":"` + authorized + `"}`},
		{http.MethodPost, "/managed/session", `{"account_id":"` + accountID + `","Authorized_At":"` + authorized + `"}`},
		{http.MethodPost, "/managed/session", `{"account_id":"` + accountID + `","account_id":"` + accountID + `","authorized_at":"` + authorized + `"}`},
		{http.MethodPost, "/managed/accounts/" + accountID + "/premium", `{"Active":false,"as_of":"` + stamp + `"}`},
		{http.MethodPut, managedRecoveryKeyPath(accountID), `{"Expect_Absent":true}`},
	} {
		recorder := sendBridgeRaw(handler, check.method, check.path, check.body, "application/json", bridgeToken)
		requireErrorKey(t, recorder, http.StatusBadRequest, "invalid_json", check.method+" "+check.body)
	}
}

// G5: the 4 KiB revoke cap, pinned with a body that is otherwise valid: at the
// cap it stamps, one byte over it deletes unstamped and keeps the earlier stamp.
func TestManagedRevokeBodyCapKeepsTheEarlierStamp(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedstrict06"
	now := time.Now().UTC()
	first := now.Add(-time.Hour)
	second := now.Add(-time.Minute)
	padded := func(asOf time.Time, size int) string {
		head := `{"as_of":"` + asOf.Format(time.RFC3339Nano) + `"`
		return head + strings.Repeat(" ", size-len(head)-1) + "}"
	}

	mintManagedAt(t, handler, accountID, first.Add(-time.Hour), http.StatusOK)
	atCap := padded(first, 4096)
	recorder := sendBridgeRaw(handler, http.MethodPost, sessionsRevokePath(accountID), atCap, "application/json", bridgeToken)
	if recorder.Code != http.StatusOK || len(atCap) != 4096 {
		t.Fatalf("revoke at the cap (%d bytes): status %d, body %s", len(atCap), recorder.Code, recorder.Body.String())
	}
	mintManagedAt(t, handler, accountID, first, http.StatusConflict)

	token := mintManagedAt(t, handler, accountID, first.Add(time.Second), http.StatusOK)
	overCap := padded(second, 4097)
	recorder = sendBridgeRaw(handler, http.MethodPost, sessionsRevokePath(accountID), overCap, "application/json", bridgeToken)
	requireErrorKey(t, recorder, http.StatusRequestEntityTooLarge, "payload_too_large", "revoke over the cap")
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusUnauthorized)
	// The over-cap stamp was dropped: an authorization between the two mints.
	mintManagedAt(t, handler, accountID, first.Add(2*time.Second), http.StatusOK)
	mintManagedAt(t, handler, accountID, first, http.StatusConflict)
}

// A bad account id answers invalid_managed_account and deletes no session,
// even when the body is malformed.
func TestManagedRevokeWithABadIDLeavesOtherSessions(t *testing.T) {
	handler := newTestServer(t)
	token := mintManagedAt(t, handler, "managedstrict07", time.Now().UTC().Add(-time.Hour), http.StatusOK)
	for _, body := range []string{`{"as_of":"garbage"}`, `{"as_of":"` + time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano) + `"}`} {
		recorder := sendBridgeRaw(handler, http.MethodPost, sessionsRevokePath("bad"), body, "application/json", bridgeToken)
		requireErrorKey(t, recorder, http.StatusBadRequest, "invalid_managed_account", "bad id "+body)
	}
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusOK)
}

// A store failure outranks a malformed body: 500, not invalid_json.
func TestManagedRevokeWithAMalformedBodyOnAStoreFailureIsInternalError(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{store: store})
	dropTable(t, dbPath, "sessions")
	recorder := sendBridgeRaw(handler, http.MethodPost, sessionsRevokePath("managedstrict08"),
		`{"as_of":"garbage"}`, "application/json", bridgeToken)
	requireErrorKey(t, recorder, http.StatusInternalServerError, "internal_error", "malformed body, store failure")
}

// A strictly shaped instant that names no real calendar time is still refused.
func TestBridgeInstantRefusesAnImpossibleDate(t *testing.T) {
	for _, text := range []string{`"2026-13-01T00:00:00Z"`, `"2026-02-30T00:00:00Z"`, `"2026-01-01T24:00:00Z"`} {
		var instant bridgeInstant
		if err := instant.UnmarshalJSON([]byte(text)); err == nil {
			t.Fatalf("%s: accepted as %v", text, instant.Time)
		}
	}
}

func TestHasExactKeysRefusesMalformedObjects(t *testing.T) {
	allowed := map[string]struct{}{"as_of": {}}
	for _, raw := range []string{`}`, `x`, `{1:2}`, `{"as_of"`, `{"as_of":}`} {
		if hasExactKeys([]byte(raw), allowed) {
			t.Fatalf("%q: accepted", raw)
		}
	}
	if !hasExactKeys([]byte(`[1]`), allowed) {
		t.Fatal("a non-object body must pass to the full decode")
	}
}

// A bridge route that requires a body answers invalid_json to an empty or
// blank one, never decoding it as an all-zero payload.
func TestBridgeRoutesRequiringABodyRefuseAnEmptyOne(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedstrict09"
	for _, check := range []struct{ method, path string }{
		{http.MethodPost, "/managed/session"},
		{http.MethodPost, "/managed/accounts/" + accountID + "/premium"},
		{http.MethodPut, managedRecoveryKeyPath(accountID)},
	} {
		for _, body := range []string{"", " \n\t"} {
			recorder := sendBridgeRaw(handler, check.method, check.path, body, "application/json", bridgeToken)
			requireErrorKey(t, recorder, http.StatusBadRequest, "invalid_json", check.method+" "+check.path+" body "+body)
		}
	}
}
