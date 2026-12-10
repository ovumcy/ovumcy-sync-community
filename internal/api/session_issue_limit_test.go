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
// bounds a loop of own-credential logins. N logins pass, the N+1st is the
// generic invalid-credentials 401 (no Retry-After), and another account is
// unaffected.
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
	// Over the budget the answer is the generic invalid-credentials 401,
	// with no Retry-After.
	_, header := loginAccountID(t, handler, "owner@example.com", "correct horse battery staple", http.StatusUnauthorized)
	if got := header.Get("Retry-After"); got != "" {
		t.Fatalf("Retry-After = %q, want none", got)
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

// TestOverLimitRightWrongAndUnknownLoginsAreIndistinguishable: with the
// account's budget spent, the right password, a wrong password and an unknown
// login all get the same status and body.
func TestOverLimitRightWrongAndUnknownLoginsAreIndistinguishable(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{
		authRateLimitCount:  5,
		authRateLimitWindow: 15 * time.Minute,
	})
	registerOwner(t, handler)
	accountID, _ := loginAccountID(t, handler, "owner@example.com", "correct horse battery staple", http.StatusOK)
	spendSessionIssueBudget(handler.(*Server), accountID)

	// Over limit, the right password, a wrong password and an unknown login
	// are indistinguishable: same status, same body, no Retry-After.
	var bodies []string
	for _, attempt := range [][2]string{
		{"owner@example.com", "correct horse battery staple"},
		{"owner@example.com", "wrong password entirely"},
		{"nobody@example.com", "wrong password entirely"},
	} {
		response := performJSONRequest(t, handler, http.MethodPost, "/auth/login",
			map[string]string{"login": attempt[0], "password": attempt[1]}, "", http.StatusUnauthorized)
		if got := response.Header().Get("Retry-After"); got != "" {
			t.Fatalf("Retry-After = %q, want none", got)
		}
		bodies = append(bodies, response.Body.String())
	}
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Fatalf("over-limit answers differ: %q", bodies)
	}
}

// TestTOTPChallengeCompletionIsMeteredPerAccount: the second factor issues a
// session too, so a spent account budget answers the completion as a wrong
// code.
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

	// Over limit a wrong and a right code are answered alike, as a wrong code
	// (401, same body, no Retry-After).
	rightCode := security.GenerateTOTPCode(secret, step+1)
	var bodies []string
	for _, code := range []string{"000000", rightCode} {
		response := performJSONRequest(t, handler, http.MethodPost, "/auth/totp/challenge",
			map[string]string{"challenge_id": challengeID, "code": code}, "", http.StatusUnauthorized)
		if got := response.Header().Get("Retry-After"); got != "" {
			t.Fatalf("Retry-After = %q, want none", got)
		}
		bodies = append(bodies, response.Body.String())
	}
	if bodies[0] != bodies[1] {
		t.Fatalf("over-limit answers differ: %q", bodies)
	}

	// The refusals claimed no step and counted no failed attempt: once the
	// budget reopens, the same code on the same challenge still completes.
	handler.(*Server).sessionIssueLimiter.Reset("session_issue:" + challenged.AccountID)
	performJSONRequest(t, handler, http.MethodPost, "/auth/totp/challenge",
		map[string]string{"challenge_id": challengeID, "code": rightCode}, "", http.StatusOK)
}

// TestSessionIssueBudgetWindowRolls pins the gate itself: a spent bucket
// refuses and admits again once its window ends.
func TestSessionIssueBudgetWindowRolls(t *testing.T) {
	server := &Server{sessionIssueLimiter: security.NewRateLimiter(2, 80*time.Millisecond)}
	gate := func(accountID string) bool {
		_, ok := server.sessionIssueGate(accountID)
		return ok
	}

	refund, ok := server.sessionIssueGate("account-a")
	if !ok {
		t.Fatal("a session inside the budget was refused")
	}
	refund()
	refund() // a second call returns nothing more
	for range 2 {
		if !gate("account-a") {
			t.Fatal("a session inside the budget was refused (a refunded slot was not returned)")
		}
	}
	if gate("account-a") || !server.sessionIssuePeek("account-a") {
		t.Fatal("N+1st was admitted, or the spent bucket does not peek as full (a double refund freed a slot)")
	}
	refused, ok := server.sessionIssueGate("account-a")
	if ok {
		t.Fatal("a charge on the spent bucket was admitted")
	}
	refused()
	if !server.sessionIssuePeek("account-a") {
		t.Fatal("refunding a refused charge freed an admitted slot")
	}
	if server.sessionIssuePeek("account-b") {
		t.Fatal("another account peeks as full")
	}
	if !gate("account-b") {
		t.Fatal("another account was refused")
	}

	time.Sleep(120 * time.Millisecond)
	if server.sessionIssuePeek("account-a") || !gate("account-a") {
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
