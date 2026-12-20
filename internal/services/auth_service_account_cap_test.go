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
