package api

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

const bridgeToken = "test-managed-bridge-token"

func mintManagedAt(t *testing.T, handler http.Handler, accountID string, authorizedAt time.Time, want int) string {
	t.Helper()
	response := performJSONRequest(t, handler, http.MethodPost, "/managed/session", map[string]string{
		"account_id":    accountID,
		"authorized_at": authorizedAt.Format(time.RFC3339Nano),
	}, bridgeToken, want)
	var payload struct {
		SessionToken string `json:"session_token"`
		Error        string `json:"error"`
	}
	decodeResponse(t, response.Body.Bytes(), &payload)
	if want == http.StatusConflict && payload.Error != "managed_authorization_revoked" {
		t.Fatalf("refused mint error = %q, want managed_authorization_revoked", payload.Error)
	}
	return payload.SessionToken
}

func revokeManagedAsOf(t *testing.T, handler http.Handler, accountID string, asOf time.Time) {
	t.Helper()
	performJSONRequest(t, handler, http.MethodPost, sessionsRevokePath(accountID),
		map[string]string{"as_of": asOf.Format(time.RFC3339Nano)}, bridgeToken, http.StatusOK)
}

// A mint authorized at or before the newest stamped revoke inserts nothing
// even when it arrives after the revoke; one authorized later is issued.
func TestManagedMintAuthorizedBeforeARevokeIsRefused(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedepoch01"
	revokeAt := time.Now().UTC().Add(-time.Minute)
	mintManagedAt(t, handler, accountID, revokeAt.Add(-time.Hour), http.StatusOK)

	revokeManagedAsOf(t, handler, accountID, revokeAt)
	mintManagedAt(t, handler, accountID, revokeAt.Add(-time.Second), http.StatusConflict)
	mintManagedAt(t, handler, accountID, revokeAt, http.StatusConflict)

	// An older revoke never moves the stamp backwards.
	revokeManagedAsOf(t, handler, accountID, revokeAt.Add(-time.Hour))
	mintManagedAt(t, handler, accountID, revokeAt.Add(-30*time.Minute), http.StatusConflict)

	token := mintManagedAt(t, handler, accountID, revokeAt.Add(time.Nanosecond), http.StatusOK)
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusOK)
}

// mint → revoke(T) → erase → a stale mint authorized at or before T cannot
// recreate the erased account with a session; a later authorization can.
func TestManagedMintAuthorizedBeforeARevokeIsRefusedAfterTheErase(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedepoch06"
	revokeAt := time.Now().UTC().Add(-time.Minute)
	mintManagedAt(t, handler, accountID, revokeAt.Add(-time.Hour), http.StatusOK)
	revokeManagedAsOf(t, handler, accountID, revokeAt)
	performJSONRequest(t, handler, http.MethodDelete, "/managed/accounts/"+accountID, nil, bridgeToken, http.StatusOK)

	mintManagedAt(t, handler, accountID, revokeAt.Add(-time.Second), http.StatusConflict)
	mintManagedAt(t, handler, accountID, revokeAt, http.StatusConflict)
	token := mintManagedAt(t, handler, accountID, revokeAt.Add(time.Nanosecond), http.StatusOK)
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusOK)
}

// An authorized_at older than 30 days is refused before any write; one inside
// the bound mints.
func TestManagedMintRefusesAnAuthorizationOlderThanThirtyDays(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedepoch07"
	now := time.Now().UTC()
	response := performJSONRequest(t, handler, http.MethodPost, "/managed/session", map[string]string{
		"account_id":    accountID,
		"authorized_at": now.Add(-30*24*time.Hour - time.Minute).Format(time.RFC3339Nano),
	}, bridgeToken, http.StatusBadRequest)
	var payload map[string]string
	decodeResponse(t, response.Body.Bytes(), &payload)
	if payload["error"] != "invalid_managed_instant" {
		t.Fatalf("error = %q, want invalid_managed_instant", payload["error"])
	}
	mintManagedAt(t, handler, accountID, now.Add(-30*24*time.Hour+time.Minute), http.StatusOK)
}

func requireInvalidManagedInstant(t *testing.T, handler http.Handler, path string, body any) {
	t.Helper()
	response := performJSONRequest(t, handler, http.MethodPost, path, body, bridgeToken, http.StatusBadRequest)
	var payload map[string]string
	decodeResponse(t, response.Body.Bytes(), &payload)
	if payload["error"] != "invalid_managed_instant" {
		t.Fatalf("POST %s %v: error = %q, want invalid_managed_instant", path, body, payload["error"])
	}
}

// A mint without authorized_at is refused before anything is written: no
// session, and no managed account row.
func TestManagedMintWithoutAuthorizedAtIsRefused(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedepoch08"
	for _, body := range []any{
		map[string]string{"account_id": accountID},
		map[string]any{"account_id": accountID, "authorized_at": nil},
	} {
		requireInvalidManagedInstant(t, handler, "/managed/session", body)
	}
	performJSONRequest(t, handler, http.MethodPut, managedRecoveryKeyPath(accountID),
		expectAbsentRecoveryKeyBody(strings.Repeat("d", 16)), bridgeToken, http.StatusNotFound)
}

// A revoke without as_of answers 400 but still deletes the sessions, and
// stores no stamp: an older authorization still mints afterwards.
func TestManagedRevokeWithoutAsOfStillDeletesSessionsAndStampsNothing(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedepoch09"
	authorizedAt := time.Now().UTC().Add(-time.Hour)
	for _, body := range []any{nil, map[string]any{}, map[string]any{"as_of": nil}} {
		token := mintManagedAt(t, handler, accountID, authorizedAt, http.StatusOK)
		requireInvalidManagedInstant(t, handler, sessionsRevokePath(accountID), body)
		performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusUnauthorized)
	}
	mintManagedAt(t, handler, accountID, authorizedAt, http.StatusOK)
}

// A revoke whose body fails to decode answers 400 invalid_json (413
// payload_too_large when oversize) but still
// deletes the sessions and stamps nothing; an oversize body included.
func TestManagedRevokeWithAMalformedBodyStillDeletesSessionsAndStampsNothing(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedepoch10"
	authorizedAt := time.Now().UTC().Add(-time.Hour)
	stamp := time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)
	for _, body := range []string{
		`{"as_of":"garbage"}`,
		`{"as_of":12}`,
		`{"as_of":"` + stamp + `","extra":1}`,
		`{"as_of":"` + stamp + `"}{}`,
		`{"as_of":`,
		`[]`,
		`{"as_of":"` + stamp + `","pad":"` + strings.Repeat("x", 5<<10) + `"}`,
	} {
		token := mintManagedAt(t, handler, accountID, authorizedAt, http.StatusOK)
		wantStatus, wantKey := http.StatusBadRequest, "invalid_json"
		if len(body) > 4<<10 {
			wantStatus, wantKey = http.StatusRequestEntityTooLarge, "payload_too_large"
		}
		response := performRawRequest(t, handler, http.MethodPost, sessionsRevokePath(accountID),
			[]byte(body), bridgeToken, wantStatus)
		var payload map[string]string
		decodeResponse(t, response.Body.Bytes(), &payload)
		if payload["error"] != wantKey {
			t.Fatalf("body %.40q: error = %q, want %s", body, payload["error"], wantKey)
		}
		performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusUnauthorized)
	}
	mintManagedAt(t, handler, accountID, authorizedAt, http.StatusOK)
}

// A malformed body never outranks the path id: a bad id still answers
// invalid_managed_account.
func TestManagedRevokeWithAMalformedBodyAndABadIDIsInvalidAccount(t *testing.T) {
	handler := newTestServer(t)
	response := performRawRequest(t, handler, http.MethodPost, sessionsRevokePath("bad"),
		[]byte(`{"as_of":"garbage"}`), bridgeToken, http.StatusBadRequest)
	var payload map[string]string
	decodeResponse(t, response.Body.Bytes(), &payload)
	if payload["error"] != "invalid_managed_account" {
		t.Fatalf("error = %q, want invalid_managed_account", payload["error"])
	}
}

// A session minted before a stamped revoke is deleted by it.
func TestManagedRevokeAfterAMintDeletesItsSession(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedepoch02"
	authorizedAt := time.Now().UTC().Add(-time.Minute)
	token := mintManagedAt(t, handler, accountID, authorizedAt, http.StatusOK)

	revokeManagedAsOf(t, handler, accountID, authorizedAt.Add(time.Second))
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusUnauthorized)
}

// A revoke whose as_of is out of bounds answers 400 but still deletes the
// sessions: a skewed caller clock never leaves them live.
func TestManagedRevokeWithAnOutOfBoundsAsOfStillDeletesSessions(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedepoch05"
	token := mintManagedAt(t, handler, accountID, time.Now().UTC().Add(-time.Minute), http.StatusOK)

	performJSONRequest(t, handler, http.MethodPost, sessionsRevokePath(accountID),
		map[string]string{"as_of": time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)},
		bridgeToken, http.StatusBadRequest)
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusUnauthorized)
}

// A lapsed account still answers managed_account_lapsed when the mint
// carries an authorization instant the stamp does not outrank.
func TestManagedMintWithAuthorizedAtOnALapsedAccountIsLapsed(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedepoch03"
	now := time.Now().UTC()
	mintManagedAt(t, handler, accountID, now.Add(-time.Hour), http.StatusOK)
	performJSONRequest(t, handler, http.MethodPost, "/managed/accounts/"+accountID+"/premium",
		map[string]any{"active": false, "as_of": now.Add(-time.Minute).Format(time.RFC3339Nano)}, bridgeToken, http.StatusOK)

	response := performJSONRequest(t, handler, http.MethodPost, "/managed/session", map[string]string{
		"account_id":    accountID,
		"authorized_at": now.Format(time.RFC3339Nano),
	}, bridgeToken, http.StatusConflict)
	var payload map[string]string
	decodeResponse(t, response.Body.Bytes(), &payload)
	if payload["error"] != "managed_account_lapsed" {
		t.Fatalf("error = %q, want managed_account_lapsed", payload["error"])
	}
}

// Instants outside the entitlement signal's bounds are refused on both
// routes; neither writes a stamp.
func TestManagedRevokeAndMintRefuseOutOfBoundsInstants(t *testing.T) {
	handler := newTestServer(t)
	const accountID = "managedepoch04"
	for _, instant := range []string{
		time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
		"1969-12-31T23:59:59Z",
		"0001-01-01T00:00:00Z",
	} {
		for _, call := range []struct{ path, field string }{
			{"/managed/session", "authorized_at"},
			{sessionsRevokePath(accountID), "as_of"},
		} {
			body := map[string]string{call.field: instant}
			if call.field == "authorized_at" {
				body["account_id"] = accountID
			}
			response := performJSONRequest(t, handler, http.MethodPost, call.path, body, bridgeToken, http.StatusBadRequest)
			var payload map[string]string
			decodeResponse(t, response.Body.Bytes(), &payload)
			if payload["error"] != "invalid_managed_instant" {
				t.Fatalf("%s %s=%s: error = %q, want invalid_managed_instant", call.path, call.field, instant, payload["error"])
			}
		}
	}
}
