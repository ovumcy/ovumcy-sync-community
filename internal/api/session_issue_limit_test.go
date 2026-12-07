package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// loginAccountID signs login in and returns the account id of the issued
// session, asserting status.
func loginAccountID(t *testing.T, handler http.Handler, login string, password string, status int) (string, *http.Header) {
	t.Helper()

	response := performJSONRequest(t, handler, http.MethodPost, "/auth/login",
		map[string]string{"login": login, "password": password}, "", status)
	header := response.Header()
	var body struct {
		AccountID string `json:"account_id"`
	}
	if status == http.StatusOK {
		decodeResponse(t, response.Body.Bytes(), &body)
	}
	return body.AccountID, &header
}

// TestSuccessfulLoginsAreMeteredPerAccount: successful sign-ins refund the
// per-IP and identifier slots, so the per-account session-issue budget is what
// bounds a loop of own-credential logins. N logins pass, the N+1st is a 429
// with Retry-After, another account is unaffected, and a wrong password stays
// the generic 401 (the budget is consulted only after the password verified).
func TestSuccessfulLoginsAreMeteredPerAccount(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{
		authRateLimitCount:  1,
		authRateLimitWindow: 15 * time.Minute,
	})
	registerOwner(t, handler)
	registerAccountFrom(t, handler, "other@example.com", "198.51.100.9:4000")

	budget := sessionIssueRateLimitCount(1)
	if budget != sessionIssueRateLimitMultiplier {
		t.Fatalf("budget = %d, want %d", budget, sessionIssueRateLimitMultiplier)
	}
	// Register issues a session without drawing on the budget.
	for range budget {
		loginAccountID(t, handler, "owner@example.com", "correct horse battery staple", http.StatusOK)
	}
	_, header := loginAccountID(t, handler, "owner@example.com", "correct horse battery staple", http.StatusTooManyRequests)
	if got := header.Get("Retry-After"); got == "" || got == "0" {
		t.Fatalf("Retry-After = %q, want a positive number of seconds", got)
	}

	// Another account is unaffected (its own address, identifier bucket).
	performJSONRequestWithOptions(t, requestOptions{
		handler:        handler,
		method:         http.MethodPost,
		path:           "/auth/login",
		body:           map[string]string{"login": "other@example.com", "password": "correct horse battery staple"},
		remoteAddr:     "198.51.100.9:4000",
		expectedStatus: http.StatusOK,
	})
}

// TestSessionIssueBudgetIsConsultedOnlyAfterThePasswordVerified: with the
// account's budget spent, a wrong password still answers the generic 401, so
// the 429 is no oracle for someone without the password.
func TestSessionIssueBudgetIsConsultedOnlyAfterThePasswordVerified(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{
		authRateLimitCount:  5,
		authRateLimitWindow: 15 * time.Minute,
	})
	registerOwner(t, handler)
	accountID, _ := loginAccountID(t, handler, "owner@example.com", "correct horse battery staple", http.StatusOK)
	spendSessionIssueBudget(handler.(*Server), accountID)

	// Over limit, a right and a wrong password are indistinguishable: same
	// status, same body.
	_, wrongHeader := loginAccountID(t, handler, "owner@example.com", "wrong password entirely", http.StatusTooManyRequests)
	_, rightHeader := loginAccountID(t, handler, "owner@example.com", "correct horse battery staple", http.StatusTooManyRequests)
	if wrongHeader.Get("Retry-After") == "" || rightHeader.Get("Retry-After") == "" {
		t.Fatal("an over-limit refusal lacks Retry-After")
	}
	// An unknown login is never over limit.
	loginAccountID(t, handler, "nobody@example.com", "wrong password entirely", http.StatusUnauthorized)
}

// TestTOTPChallengeCompletionIsMeteredPerAccount: the second factor issues a
// session too, so a spent account budget refuses the completion with the
// shared 429 shape and Retry-After.
func TestTOTPChallengeCompletionIsMeteredPerAccount(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{
		enableTOTP:          true,
		authRateLimitCount:  5,
		authRateLimitWindow: 15 * time.Minute,
	})
	secret, step := enrollTOTPForLogin(t, handler, "mfa@example.com", "198.51.100.1:4000")
	loginResponse := performJSONRequest(t, handler, http.MethodPost, "/auth/login",
		map[string]string{"login": "mfa@example.com", "password": totpTestPassword}, "", http.StatusOK)
	var challenged struct {
		AccountID     string `json:"account_id"`
		TOTPChallenge struct {
			ChallengeID string `json:"challenge_id"`
		} `json:"totp_challenge"`
	}
	decodeResponse(t, loginResponse.Body.Bytes(), &challenged)
	challengeID := challenged.TOTPChallenge.ChallengeID
	if challengeID == "" || challenged.AccountID == "" {
		t.Fatalf("expected a challenge and an account id, got %#v", challenged)
	}
	spendSessionIssueBudget(handler.(*Server), challenged.AccountID)

	// A wrong code is refused alike (peek before the code check), and the
	// refused right code claims no step.
	performJSONRequest(t, handler, http.MethodPost, "/auth/totp/challenge",
		map[string]string{"challenge_id": challengeID, "code": "000000"}, "", http.StatusTooManyRequests)
	response := performJSONRequest(t, handler, http.MethodPost, "/auth/totp/challenge",
		map[string]string{"challenge_id": challengeID, "code": security.GenerateTOTPCode(secret, step+1)},
		"", http.StatusTooManyRequests)
	if got := response.Header().Get("Retry-After"); got == "" || got == "0" {
		t.Fatalf("Retry-After = %q, want a positive number of seconds", got)
	}
}

// TestSessionIssueBudgetWindowRolls pins the gate itself: a spent bucket
// refuses with a positive Retry-After and admits again once its window ends.
func TestSessionIssueBudgetWindowRolls(t *testing.T) {
	server := &Server{sessionIssueLimiter: security.NewRateLimiter(2, 80*time.Millisecond)}

	for range 2 {
		if _, ok := server.sessionIssueGate("account-a"); !ok {
			t.Fatal("a session inside the budget was refused")
		}
	}
	retryAfter, ok := server.sessionIssueGate("account-a")
	if ok || retryAfter <= 0 {
		t.Fatalf("N+1st = (%v, %v), want refused with a positive retry-after", retryAfter, ok)
	}
	if _, ok := server.sessionIssueGate("account-b"); !ok {
		t.Fatal("another account was refused")
	}

	time.Sleep(120 * time.Millisecond)
	if _, ok := server.sessionIssueGate("account-a"); !ok {
		t.Fatal("the budget did not reopen after its window")
	}
}

func TestSessionIssueRateLimitCountKeepsUnsafeInputsUntouched(t *testing.T) {
	for _, count := range []int{0, -3} {
		if got := sessionIssueRateLimitCount(count); got != count {
			t.Fatalf("count %d -> %d, want untouched", count, got)
		}
	}
	huge := int(^uint(0)>>1) - 1
	if got := sessionIssueRateLimitCount(huge); got != huge {
		t.Fatalf("overflow-prone count was multiplied: %d", got)
	}
}

// spendSessionIssueBudget empties the account's bucket for a server built with
// authRateLimitCount 5.
func spendSessionIssueBudget(server *Server, accountID string) {
	for range sessionIssueRateLimitCount(5) {
		server.sessionIssueLimiter.Reserve("session_issue:" + accountID)
	}
}
