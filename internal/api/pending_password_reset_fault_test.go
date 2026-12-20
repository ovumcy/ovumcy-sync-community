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

// The cancel spends the shared wrong-password budget of the step-up routes: once
// other step-up routes have used it up, the cancel is throttled before it
// reads a password, and the held reset stays.
func TestCancelPendingPasswordResetIsThrottledByTheSharedStepUpBudget(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{
		authRateLimitCount:  5,
		authRateLimitWindow: 15 * time.Minute,
		enableTOTP:          true,
	})
	token := registerStepUpOwner(t, handler)

	wrong := stepUpCalls("wrong password entirely")["regen"]
	for range 5 {
		performJSONRequest(t, handler, wrong.method, wrong.path, wrong.body, token, http.StatusUnauthorized)
	}

	response := performJSONRequest(t, handler, http.MethodDelete, "/account/pending-reset",
		map[string]string{"current_password": stepUpOwnerPassword}, token, http.StatusTooManyRequests)
	assertRateLimited(t, response)
}
