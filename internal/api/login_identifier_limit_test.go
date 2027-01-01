package api

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

const lockoutVictimLogin = "victim@example.com"

func registerLockoutVictim(t *testing.T, handler http.Handler) registerPayload {
	t.Helper()

	response := performJSONRequestWithOptions(t, requestOptions{
		handler:        handler,
		method:         http.MethodPost,
		path:           "/auth/register",
		body:           map[string]string{"login": lockoutVictimLogin, "password": "correct horse battery staple"},
		remoteAddr:     "198.51.100.200:1000",
		expectedStatus: http.StatusCreated,
	})
	var payload registerPayload
	decodeResponse(t, response.Body.Bytes(), &payload)
	return payload
}

// loginAs sends one login for the victim from its own source address, so the
// per-IP gate never fires and only the identifier bucket is exercised.
func loginAs(t *testing.T, handler http.Handler, sourceIndex int, password string, expectedStatus int) {
	t.Helper()

	performJSONRequestWithOptions(t, requestOptions{
		handler:        handler,
		method:         http.MethodPost,
		path:           "/auth/login",
		body:           map[string]string{"login": lockoutVictimLogin, "password": password},
		remoteAddr:     fmt.Sprintf("203.0.113.%d:4000", sourceIndex),
		expectedStatus: expectedStatus,
	})
}

func TestLoginIdentifierBucketChargesOnlyFailures(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 2})
	registerLockoutVictim(t, handler)

	for i := 1; i <= 4; i++ {
		loginAs(t, handler, i, "correct horse battery staple", http.StatusOK)
	}
	loginAs(t, handler, 5, "wrong password", http.StatusUnauthorized)
	loginAs(t, handler, 6, "wrong password", http.StatusUnauthorized)
	loginAs(t, handler, 7, "correct horse battery staple", http.StatusTooManyRequests)
}

func TestForgotPasswordClearsLoginIdentifierLockout(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 2})
	victim := registerLockoutVictim(t, handler)

	loginAs(t, handler, 1, "wrong password", http.StatusUnauthorized)
	loginAs(t, handler, 2, "wrong password", http.StatusUnauthorized)
	loginAs(t, handler, 3, "correct horse battery staple", http.StatusTooManyRequests)

	performJSONRequestWithOptions(t, requestOptions{
		handler:        handler,
		method:         http.MethodPost,
		path:           "/auth/forgot-password",
		body:           map[string]string{"login": lockoutVictimLogin, "recovery_code": victim.RecoveryCode},
		remoteAddr:     "198.51.100.201:1000",
		expectedStatus: http.StatusOK,
	})

	loginAs(t, handler, 4, "correct horse battery staple", http.StatusOK)
}

// A right recovery code empties the login's bucket once per window and account,
// and an accepted one answers the same whether it did or not.
func TestForgotPasswordClearsLoginIdentifierLockoutOncePerWindow(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 2})
	server := handler.(*Server)
	victim := registerLockoutVictim(t, handler)
	source := 0
	login := func(password string, expectedStatus int) {
		t.Helper()
		source++
		loginAs(t, handler, source, password, expectedStatus)
	}
	lockOut := func() {
		t.Helper()
		login("wrong password", http.StatusUnauthorized)
		login("wrong password", http.StatusUnauthorized)
		login("correct horse battery staple", http.StatusTooManyRequests)
	}
	forgot := func(name, code string, expectedStatus int) (answered []string) {
		t.Helper()
		source++
		response := performJSONRequestWithOptions(t, requestOptions{
			handler:        handler,
			method:         http.MethodPost,
			path:           "/auth/forgot-password",
			body:           map[string]string{"login": name, "recovery_code": code},
			remoteAddr:     fmt.Sprintf("203.0.113.%d:4000", source),
			expectedStatus: expectedStatus,
		})
		var payload map[string]any
		decodeResponse(t, response.Body.Bytes(), &payload)
		for field := range payload {
			answered = append(answered, field)
		}
		for header := range response.Header() {
			answered = append(answered, header)
		}
		slices.Sort(answered)
		return answered
	}

	lockOut()
	forgot(lockoutVictimLogin, "not-the-recovery-code", http.StatusUnauthorized)
	first := forgot(lockoutVictimLogin, victim.RecoveryCode, http.StatusOK)
	lockOut()
	second := forgot(" VICTIM@example.com ", victim.RecoveryCode, http.StatusOK)
	login("correct horse battery staple", http.StatusTooManyRequests)
	if !slices.Equal(first, second) {
		t.Errorf("the answers differ: %v and %v", first, second)
	}

	// The one time comes back with the window of the credential limits, which is
	// a minute here. A window of a millisecond shows the end of one.
	refused, ok := server.loginEmptiedLimiter.Reserve(victim.AccountID)
	if left := server.loginEmptiedLimiter.RetryAfter(refused); ok || left <= 0 || left > time.Minute {
		t.Fatalf("the one time is not used up for the rest of the minute: %v, %v left", ok, left)
	}
	server.loginEmptiedLimiter = security.NewRateLimiter(1, time.Millisecond)
	for range 2 {
		for server.loginEmptiedLimiter.Full(victim.AccountID) {
			time.Sleep(time.Millisecond)
		}
		forgot(lockoutVictimLogin, victim.RecoveryCode, http.StatusOK)
		lockOut()
	}
}

func TestFailedForgotPasswordKeepsLoginIdentifierLockout(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 2})
	registerLockoutVictim(t, handler)

	loginAs(t, handler, 1, "wrong password", http.StatusUnauthorized)
	loginAs(t, handler, 2, "wrong password", http.StatusUnauthorized)

	performJSONRequestWithOptions(t, requestOptions{
		handler:        handler,
		method:         http.MethodPost,
		path:           "/auth/forgot-password",
		body:           map[string]string{"login": lockoutVictimLogin, "recovery_code": "not-the-recovery-code"},
		remoteAddr:     "198.51.100.201:1000",
		expectedStatus: http.StatusUnauthorized,
	})

	loginAs(t, handler, 3, "correct horse battery staple", http.StatusTooManyRequests)
}
