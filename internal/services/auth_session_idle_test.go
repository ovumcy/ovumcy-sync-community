package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// idleAuthAt returns an AuthService whose clock reads *clock, with the
// store's session guards following it and the store's idle bound set to idle,
// plus a session token registered at the starting clock.
func idleAuthAt(t *testing.T, idle time.Duration, clock *time.Time) (*AuthService, string) {
	t.Helper()
	store := openTestStore(t)
	store.SetSessionIdleTTL(idle)
	auth := NewAuthService(store, 720*time.Hour)
	auth.now = func() time.Time { return *clock }
	followServiceClock(store, auth)
	registered, err := auth.Register(context.Background(), "idle@example.com", "correct horse battery staple")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	return auth, registered.SessionToken
}

// A session unused for the idle bound is refused long before its absolute
// expiry; use inside the bound slides the window forward.
func TestAuthenticateEnforcesTheIdleBound(t *testing.T) {
	ctx := context.Background()
	clock := time.Now().UTC()
	start := clock
	auth, token := idleAuthAt(t, time.Hour, &clock)

	for _, offset := range []time.Duration{50 * time.Minute, 100 * time.Minute} {
		clock = start.Add(offset)
		if _, err := auth.Authenticate(ctx, token); err != nil {
			t.Fatalf("authenticate %s after start, inside the slid bound: %v", offset, err)
		}
	}

	clock = start.Add(161 * time.Minute)
	if _, err := auth.Authenticate(ctx, token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("authenticate past the idle bound: want ErrUnauthorized, got %v", err)
	}
}

// The bound is exclusive: a session last seen exactly the idle bound ago is
// already over, matching the store guards' julianday comparison.
func TestAuthenticateRefusesASessionAtExactlyTheIdleBound(t *testing.T) {
	clock := time.Now().UTC()
	start := clock
	auth, token := idleAuthAt(t, time.Hour, &clock)

	clock = start.Add(time.Hour)
	if _, err := auth.Authenticate(context.Background(), token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("authenticate at the idle bound: want ErrUnauthorized, got %v", err)
	}
}

// Retrying an idle token does not revive it: the refusal leaves last_seen_at
// where it was, so no amount of presenting a stolen idle token reopens it.
func TestAuthenticateRetriesNeverReviveAnIdleSession(t *testing.T) {
	ctx := context.Background()
	clock := time.Now().UTC()
	start := clock
	auth, token := idleAuthAt(t, time.Hour, &clock)

	for i := range 3 {
		clock = start.Add(61*time.Minute + time.Duration(i)*time.Second)
		if _, err := auth.Authenticate(ctx, token); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("retry %d on an idle session: want ErrUnauthorized, got %v", i, err)
		}
	}
	session, err := auth.store.FindSessionByTokenHash(ctx, security.HashToken(token))
	if err != nil {
		t.Fatalf("find session: %v", err)
	}
	if !session.LastSeenAt.Equal(start) {
		t.Fatalf("a refused request must not move last_seen_at, got %s want %s", session.LastSeenAt, start)
	}
}

// sessionIdle is Authenticate's own check, which still refuses an idle
// session when the last_seen_at write fails for a reason other than a
// vanished row; the store's touch refusal is the second line, not the only.
func TestSessionIdleBoundary(t *testing.T) {
	seen := time.Now().UTC()
	session := models.Session{LastSeenAt: seen}
	for _, test := range []struct {
		name string
		idle time.Duration
		now  time.Time
		want bool
	}{
		{name: "inside", idle: time.Hour, now: seen.Add(59 * time.Minute), want: false},
		{name: "at the bound", idle: time.Hour, now: seen.Add(time.Hour), want: true},
		{name: "past", idle: time.Hour, now: seen.Add(2 * time.Hour), want: true},
		{name: "disabled", idle: 0, now: seen.Add(1000 * time.Hour), want: false},
	} {
		if got := sessionIdle(session, test.idle, test.now); got != test.want {
			t.Errorf("%s: sessionIdle = %v, want %v", test.name, got, test.want)
		}
	}
}

// With the bound at zero only SESSION_TTL ends a session.
func TestAuthenticateIgnoresIdlenessWhenTheBoundIsZero(t *testing.T) {
	clock := time.Now().UTC()
	start := clock
	auth, token := idleAuthAt(t, 0, &clock)

	clock = start.Add(29 * 24 * time.Hour)
	if _, err := auth.Authenticate(context.Background(), token); err != nil {
		t.Fatalf("authenticate with the idle bound disabled: %v", err)
	}
	clock = start.Add(720 * time.Hour)
	if _, err := auth.Authenticate(context.Background(), token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("authenticate at SESSION_TTL: want ErrUnauthorized, got %v", err)
	}
}
