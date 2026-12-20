package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// A full cap refuses registration before any password hash is computed, and
// the refusal is the same for a fresh login and a taken one.
func TestRegisterAtTheAccountCapRefusesBeforeHashing(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	service.SetMaxAccounts(1)
	hashes := 0
	service.hashPassword = func(password string) (string, error) {
		hashes++
		return security.HashPassword(password)
	}

	ctx := context.Background()
	if _, err := service.Register(ctx, "owner@example.com", "correct horse battery staple"); err != nil {
		t.Fatalf("register under the cap: %v", err)
	}
	if hashes != 1 {
		t.Fatalf("hashes under the cap = %d, want 1", hashes)
	}

	for _, login := range []string{"second@example.com", "owner@example.com"} {
		if _, err := service.Register(ctx, login, "correct horse battery staple"); !errors.Is(err, ErrAccountLimitReached) {
			t.Fatalf("register %q at the cap: err = %v, want ErrAccountLimitReached", login, err)
		}
	}
	if hashes != 1 {
		t.Fatalf("hashes after refusals at the cap = %d, want 1", hashes)
	}

	count, err := store.CountSelfHostedAccounts(ctx)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatalf("self-hosted accounts = %d, want 1", count)
	}
}

// The capped INSERT stays the authority when the cap fills after the pre-check:
// a registration that passed the count is refused with the same limit error
// and stores nothing.
func TestRegisterRefusesWhenTheCapFillsAfterThePreCheck(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	service := NewAuthService(store, 24*time.Hour)
	service.SetMaxAccounts(1)
	rival := NewAuthService(store, 24*time.Hour)
	service.hashPassword = func(password string) (string, error) {
		// The pre-check has passed (zero accounts); a rival takes the last
		// slot before this registration's INSERT runs.
		if _, err := rival.Register(ctx, "rival@example.com", "correct horse battery staple"); err != nil {
			t.Errorf("rival registration: %v", err)
		}
		return security.HashPassword(password)
	}

	if _, err := service.Register(ctx, "late@example.com", "correct horse battery staple"); !errors.Is(err, ErrAccountLimitReached) {
		t.Fatalf("register after the cap filled: err = %v, want ErrAccountLimitReached", err)
	}
	count, err := store.CountSelfHostedAccounts(ctx)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatalf("self-hosted accounts = %d, want 1 (the rival only)", count)
	}
}
