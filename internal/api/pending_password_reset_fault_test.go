package api

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// A failing read of the held reset answers 500 internal_error on both routes
// that read it, never a guessed "nothing held" and never the store's error text.
func TestPendingPasswordResetReadsAnswerInternalErrorOnAStoreFailure(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{
		store:               store,
		authRateLimitCount:  100,
		authRateLimitWindow: 15 * time.Minute,
		syncRateLimitCount:  100,
		syncRateLimitWindow: time.Minute,
		enableTOTP:          true,
	})
	token, _, _, _ := enrollOwnerWithRecoveryCode(t, handler)
	dropTable(t, dbPath, "pending_password_resets")

	for _, path := range []string{"/account/pending-reset", "/auth/session"} {
		response := performJSONRequest(t, handler, http.MethodGet, path, nil, token, http.StatusInternalServerError)
		if !strings.Contains(response.Body.String(), `"internal_error"`) {
			t.Fatalf("%s: body %s, want the internal_error key", path, response.Body.String())
		}
		if strings.Contains(strings.ToLower(response.Body.String()), "no such table") {
			t.Fatalf("%s: the store's error text reached the client: %s", path, response.Body.String())
		}
	}
}

// A second session of the account (a stolen bearer) that spends the shared
// step-up bucket and its own cancel budget cannot throttle the owner's cancel:
// both cancel gates are per session, so the owner's request still reaches the
// password check while the other session is refused.
func TestCancelPendingPasswordResetIsNotThrottledByAnotherSession(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{
		authRateLimitCount:  5,
		authRateLimitWindow: 15 * time.Minute,
		enableTOTP:          true,
	})
	owner := registerStepUpOwner(t, handler)
	stolen := loginSessionToken(t, handler, "owner@example.com")

	wrong := stepUpCalls("wrong password entirely")["regen"]
	for range 5 {
		performJSONRequest(t, handler, wrong.method, wrong.path, wrong.body, stolen, http.StatusUnauthorized)
	}
	for range 5 {
		performRawRequest(t, handler, http.MethodDelete, "/account/pending-reset", []byte("x"), stolen, http.StatusBadRequest)
	}
	assertRateLimited(t, performRawRequest(t, handler, http.MethodDelete, "/account/pending-reset", []byte("x"), stolen, http.StatusTooManyRequests))

	response := performJSONRequest(t, handler, http.MethodDelete, "/account/pending-reset",
		map[string]string{"current_password": stepUpOwnerPassword}, owner, http.StatusNotFound)
	if !strings.Contains(response.Body.String(), `"no_pending_password_reset"`) {
		t.Fatalf("owner cancel body %s, want it past every gate", response.Body.String())
	}
}

// A wrong password on the cancel still counts against the account's shared
// step-up bucket, so the cancel adds no password guesses beyond its own
// per-session budget.
func TestCancelPendingPasswordResetWrongPasswordSpendsTheSharedStepUpBucket(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{
		authRateLimitCount:  5,
		authRateLimitWindow: 15 * time.Minute,
		enableTOTP:          true,
	})
	token, _, _, recoveryCode := enrollOwnerWithRecoveryCode(t, handler)
	resetToken := forgotForTOTPOwner(t, handler, recoveryCode)
	performJSONRequest(t, handler, http.MethodPost, "/auth/reset-password",
		map[string]string{"reset_token": resetToken, "new_password": "a brand new held password"}, "", http.StatusOK)

	for range 5 {
		performJSONRequest(t, handler, http.MethodDelete, "/account/pending-reset",
			map[string]string{"current_password": "wrong password entirely"}, token, http.StatusUnauthorized)
	}
	regen := stepUpCalls(totpTestPassword)["regen"]
	assertRateLimited(t, performJSONRequest(t, handler, regen.method, regen.path, regen.body, token, http.StatusTooManyRequests))
}
