package api

import (
	"database/sql"
	"net/http"
	"testing"
)

// TestFullDeviceRowsDoNotStopARecoveryOnAListedAccount: a phone that has only
// the phrase signs in, reads the recovery package and attaches under a new id
// although every row is taken. The phone unused for longest is signed out, the
// other stays, and the account keeps to its session limit.
func TestFullDeviceRowsDoNotStopARecoveryOnAListedAccount(t *testing.T) {
	const maxSessions = 3
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{
		store: store, maxDevices: 2, maxSessions: maxSessions, authRateLimitCount: 100,
	})
	first := registerOwner(t, handler)
	second := loginOwnerSession(t, handler)
	attachTestDevice(t, handler, first.SessionToken, "device-first11", "Pixel 7")
	attachTestDevice(t, handler, second, "device-second2", "Tablet")
	seedRegistry(t, dbPath, first.AccountID, []byte("genesis"))
	// A request after the second phone's last one makes the second phone the
	// one unused for longest.
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, first.SessionToken, http.StatusOK)

	recovering := loginOwnerSession(t, handler)
	performJSONRequest(t, handler, http.MethodGet, "/sync/recovery-package", nil, recovering, http.StatusOK)
	attachTestDevice(t, handler, recovering, "device-recovered", "New phone")

	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, second, http.StatusUnauthorized)
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, first.SessionToken, http.StatusOK)
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, recovering, http.StatusOK)

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = raw.Close() }()
	for range maxSessions + 1 {
		loginOwnerSession(t, handler)
	}
	var sessions int
	if err := raw.QueryRow(`SELECT COUNT(1) FROM sessions WHERE account_id = ?`, first.AccountID).Scan(&sessions); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if sessions != maxSessions {
		t.Fatalf("sessions = %d, want %d", sessions, maxSessions)
	}
}

// TestRemovingAPhoneOfAListedAccountEndsItsSession: the registry changes
// nothing about removal.
func TestRemovingAPhoneOfAListedAccountEndsItsSession(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{store: store})
	removed := registerOwner(t, handler)
	owner := loginOwnerSession(t, handler)
	seedRegistry(t, dbPath, removed.AccountID, []byte("genesis"))
	attachTestDevice(t, handler, removed.SessionToken, "device-abcd1234", "Pixel 7")

	performJSONRequest(t, handler, http.MethodDelete, "/sync/devices/device-abcd1234", nil, owner, http.StatusOK)

	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, removed.SessionToken, http.StatusUnauthorized)
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, owner, http.StatusOK)
}
