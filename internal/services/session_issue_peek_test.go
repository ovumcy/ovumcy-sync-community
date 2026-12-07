package services

import (
	"context"
	"testing"
	"time"
)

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
		func(string) bool { return true },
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
	service.SetSessionIssueGate(
		func(string) bool { return false },
		func(string) bool { return false },
	)
	if _, err := service.Login(context.Background(), "owner@example.com", "correct horse battery staple"); err != ErrInvalidCredentials {
		t.Fatalf("err = %v, want ErrInvalidCredentials", err)
	}
}
