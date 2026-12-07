package api

import (
	"database/sql"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

func countSessionRows(t *testing.T, dbPath string) int {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = raw.Close() }()
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&n); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	return n
}

// A stored TOTP secret that does not open under the configured key never fails
// open: the password alone mints no session at the login step or at challenge
// completion, the challenge answers 503 totp_not_configured, and the refusal
// changes no account state (TOTP stays enabled, the secret is untouched).
func TestWrongFieldKeyNeverMintsASessionFromThePasswordAlone(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wrong-key.db")
	store := newTestStore(t, dbPath)
	keyA := make([]byte, 32)
	keyB := make([]byte, 32)
	for i := range keyA {
		keyA[i] = byte(i + 1)
		keyB[i] = byte(i + 101)
	}
	serverA := newTestServerWithOptions(t, serverTestOptions{store: store, enableTOTP: true, totpKey: keyA})
	serverB := newTestServerWithOptions(t, serverTestOptions{store: store, enableTOTP: true, totpKey: keyB})

	const login = "wrongkey2@example.com"
	secret, step := enrollTOTPForLogin(t, serverA, login, "198.51.100.10:4000")
	before, err := store.FindAccountByLogin(t.Context(), login)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}
	if !before.TOTPEnabled || before.TOTPSecretEncrypted == "" {
		t.Fatalf("setup: TOTP should be enabled with a stored secret")
	}
	sessionsBefore := countSessionRows(t, dbPath)

	// Password-login step under the wrong key: a challenge only, never a token.
	resp := performJSONRequest(t, serverB, http.MethodPost, "/auth/login",
		map[string]string{"login": login, "password": totpTestPassword}, "", http.StatusOK)
	var loginBody struct {
		SessionToken  string `json:"session_token"`
		TOTPChallenge *struct {
			ChallengeID string `json:"challenge_id"`
		} `json:"totp_challenge"`
	}
	decodeResponse(t, resp.Body.Bytes(), &loginBody)
	if loginBody.SessionToken != "" || loginBody.TOTPChallenge == nil {
		t.Fatalf("login under a wrong key must issue a challenge and no session token: %#v", loginBody)
	}
	if got := countSessionRows(t, dbPath); got != sessionsBefore {
		t.Fatalf("password login minted a session row: %d -> %d", sessionsBefore, got)
	}

	// Challenge completion under the wrong key, with a valid code and with a
	// wrong one: both 503, no token, no session row.
	for _, code := range []string{security.GenerateTOTPCode(secret, step+1), "000000"} {
		resp = performJSONRequest(t, serverB, http.MethodPost, "/auth/totp/challenge",
			map[string]string{"challenge_id": loginBody.TOTPChallenge.ChallengeID, "code": code},
			"", http.StatusServiceUnavailable)
		var body map[string]any
		decodeResponse(t, resp.Body.Bytes(), &body)
		if body["error"] != "totp_not_configured" || body["session_token"] != nil {
			t.Fatalf("unexpected challenge refusal payload: %#v", body)
		}
		if got := countSessionRows(t, dbPath); got != sessionsBefore {
			t.Fatalf("challenge under a wrong key minted a session row: %d -> %d", sessionsBefore, got)
		}
	}

	after, err := store.FindAccountByLogin(t.Context(), login)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}
	if !after.TOTPEnabled || after.TOTPSecretEncrypted != before.TOTPSecretEncrypted {
		t.Fatalf("the refusal changed account state: enabled=%v secret changed=%v",
			after.TOTPEnabled, after.TOTPSecretEncrypted != before.TOTPSecretEncrypted)
	}
}
