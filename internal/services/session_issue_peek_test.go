package services

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestOverLimitCorrectAndWrongPasswordAreIndistinguishable: with the account's
// session-issue budget full, a right and a wrong password get the same error
// and the same single timing-equalization call, so the refusal is no password
// oracle. An unknown login is never over limit and keeps its 401.
func TestOverLimitCorrectAndWrongPasswordAreIndistinguishable(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	registered, err := service.Register(context.Background(), "owner@example.com", "correct horse battery staple")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	service.SetSessionIssueGate(
		func(accountID string) (time.Duration, bool) { return time.Minute, accountID == registered.AccountID },
		func(string) (time.Duration, bool) { return 0, true },
	)
	count := withCountingPasswordEqualizer(t)

	for _, password := range []string{"correct horse battery staple", "wrong password entirely"} {
		before := *count
		_, err := service.Login(context.Background(), "owner@example.com", password)
		var limited *SessionIssueLimitedError
		if !errors.As(err, &limited) || limited.RetryAfter != time.Minute {
			t.Fatalf("password %q: err = %v, want a session-issue refusal", password, err)
		}
		if *count-before != 1 {
			t.Fatalf("password %q: %d equalization calls, want 1", password, *count-before)
		}
	}

	if _, err := service.Login(context.Background(), "ghost@example.com", "any password 12345"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown login: err = %v, want ErrInvalidCredentials", err)
	}
}
