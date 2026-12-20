package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The pending-reset routes on an account with nothing held: GET answers
// pending false, DELETE answers 404 no_pending_password_reset and leaves the
// caller signed in, GET /auth/session carries no pending field, and both
// routes need a session.
func TestPendingPasswordResetRoutesWithNothingHeld(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{
		authRateLimitCount:  100,
		authRateLimitWindow: 15 * time.Minute,
		syncRateLimitCount:  100,
		syncRateLimitWindow: time.Minute,
		enableTOTP:          true,
	})
	token := registerStepUpOwner(t, handler)

	send := func(method, path, bearer string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, nil)
		request.RemoteAddr = "203.0.113.71:4000"
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}

	got := send(http.MethodGet, "/account/pending-reset", token)
	if got.Code != http.StatusOK || strings.TrimSpace(got.Body.String()) != `{"pending":false}` {
		t.Fatalf("GET: %d %s, want 200 {\"pending\":false}", got.Code, got.Body.String())
	}

	cancel := performJSONRequest(t, handler, http.MethodDelete, "/account/pending-reset",
		map[string]string{"current_password": stepUpOwnerPassword}, token, http.StatusNotFound)
	if cancel.Code != http.StatusNotFound || !strings.Contains(cancel.Body.String(), `"no_pending_password_reset"`) {
		t.Fatalf("DELETE: %d %s, want 404 no_pending_password_reset", cancel.Code, cancel.Body.String())
	}

	session := send(http.MethodGet, "/auth/session", token)
	if session.Code != http.StatusOK {
		t.Fatalf("a refused cancel must leave the session: %d", session.Code)
	}
	var view map[string]any
	if err := json.Unmarshal(session.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if _, present := view["pending_password_reset_effective_at"]; present {
		t.Fatal("no pending field without a held reset")
	}

	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		if code := send(method, "/account/pending-reset", "").Code; code != http.StatusUnauthorized {
			t.Fatalf("%s without a session: %d, want 401", method, code)
		}
	}
}
