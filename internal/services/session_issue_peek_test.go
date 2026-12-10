package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

func admitGate(string) (func(), bool)  { return func() {}, true }
func refuseGate(string) (func(), bool) { return func() {}, false }

// TestOverLimitLoginsAreIndistinguishable: with the account's session-issue
// budget full, the right password, a wrong password and an unknown login all
// answer the generic invalid-credentials error with exactly one timing
// equalization each, so the over-limit state leaks neither the password nor
// the account's existence.
func TestOverLimitLoginsAreIndistinguishable(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	registered, err := service.Register(context.Background(), "owner@example.com", "correct horse battery staple")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	service.SetSessionIssueGate(
		func(accountID string) bool { return accountID == registered.AccountID },
		admitGate,
	)
	count := withCountingPasswordEqualizer(t)

	attempts := []struct{ name, login, password string }{
		{"right password", "owner@example.com", "correct horse battery staple"},
		{"wrong password", "owner@example.com", "wrong password entirely"},
		{"unknown login", "ghost@example.com", "any password 12345"},
	}
	for _, attempt := range attempts {
		before := *count
		_, err := service.Login(context.Background(), attempt.login, attempt.password)
		if err != ErrInvalidCredentials {
			t.Fatalf("%s: err = %v, want ErrInvalidCredentials", attempt.name, err)
		}
		if *count-before != 1 {
			t.Fatalf("%s: %d equalization calls, want 1", attempt.name, *count-before)
		}
	}
}

// TestChargeRefusalAfterVerificationIsAnInvalidCredential: the peek passed but
// the charge did not fit (a concurrent sign-in took the last slot); the
// verified password is answered as a wrong one, never a distinct refusal.
func TestChargeRefusalAfterVerificationIsAnInvalidCredential(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	if _, err := service.Register(context.Background(), "owner@example.com", "correct horse battery staple"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	service.SetSessionIssueGate(func(string) bool { return false }, refuseGate)
	if _, err := service.Login(context.Background(), "owner@example.com", "correct horse battery staple"); err != ErrInvalidCredentials {
		t.Fatalf("err = %v, want ErrInvalidCredentials", err)
	}
}

// TestChargeRefusalAfterTOTPVerificationIsAnInvalidCode: the same race on the
// second factor answers a right code as a wrong one and mints nothing.
func TestChargeRefusalAfterTOTPVerificationIsAnInvalidCode(t *testing.T) {
	auth, totp, now := fixedTOTPClock(t)
	ctx := context.Background()
	accountID, _, secret, _ := enrollTOTP(t, auth, totp, now)
	challengeID, _, err := totp.IssueChallenge(ctx, accountID)
	if err != nil {
		t.Fatalf("IssueChallenge: %v", err)
	}
	auth.SetSessionIssueGate(func(string) bool { return false }, refuseGate)

	verifyNow := now.Add(security.TOTPStepSeconds * time.Second)
	totp.now = func() time.Time { return verifyNow }
	code := security.GenerateTOTPCode(secret, verifyNow.Unix()/security.TOTPStepSeconds)
	result, err := totp.VerifyChallenge(ctx, challengeID, code)
	if !errors.Is(err, ErrTOTPInvalidCode) || result.SessionToken != "" {
		t.Fatalf("expected ErrTOTPInvalidCode and no session, got %+v, %v", result, err)
	}
}

// TestSessionIssueSlotIsRefundedWhenNoSessionIsWritten: a charged slot whose
// session write the store refuses goes back, on both create paths; a written
// session keeps its slot.
func TestSessionIssueSlotIsRefundedWhenNoSessionIsWritten(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	ctx := context.Background()
	registered, err := service.Register(ctx, "owner@example.com", "correct horse battery staple")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	charged, refunded := 0, 0
	service.SetSessionIssueGate(
		func(string) bool { return false },
		func(string) (func(), bool) { charged++; return func() { refunded++ }, true },
	)

	if _, err := service.createSessionForVerifiedPassword(ctx, registered.AccountID, "moved-hash"); !errors.Is(err, errLoginStateMoved) {
		t.Fatalf("password path: err = %v, want errLoginStateMoved", err)
	}
	if _, err := service.createSessionConsumingChallenge(ctx, registered.AccountID, security.HashToken("no-such-challenge")); !errors.Is(err, ErrTOTPChallengeInvalid) {
		t.Fatalf("challenge path: err = %v, want ErrTOTPChallengeInvalid", err)
	}
	if charged != 2 || refunded != 2 {
		t.Fatalf("charged %d, refunded %d; want 2 and 2", charged, refunded)
	}

	if _, err := service.Login(ctx, "owner@example.com", "correct horse battery staple"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if charged != 3 || refunded != 2 {
		t.Fatalf("after a written session: charged %d, refunded %d; want 3 and 2", charged, refunded)
	}
}

// TestNilRefundFromGateIsCallable: a gate that admits without a refund still
// hands the caller a callable no-op, so a failed write cannot panic.
func TestNilRefundFromGateIsCallable(t *testing.T) {
	service := NewAuthService(openTestStore(t), 24*time.Hour)
	service.SetSessionIssueGate(
		func(string) bool { return false },
		func(string) (func(), bool) { return nil, true },
	)
	refund, ok := service.chargeSessionIssueBudget("account-a")
	if !ok || refund == nil {
		t.Fatalf("ok = %v, refund nil = %v; want true and a callable refund", ok, refund == nil)
	}
	refund()
}
