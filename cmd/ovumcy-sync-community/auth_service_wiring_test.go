package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/config"
	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// The serve path's AuthService must carry MAX_ACCOUNTS: with a cap of 1 the
// second registration is refused, and with none registration stays open.
func TestNewAuthServiceAppliesTheConfiguredAccountCap(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(filepath.Join(t.TempDir(), "wiring-cap.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	if err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	const password = "correct horse battery staple"
	capped := newAuthService(store, config.Config{SessionTTL: time.Hour, MaxSessionsPerAccount: 2, MaxAccounts: 1})
	if _, err := capped.Register(ctx, "first@example.com", password); err != nil {
		t.Fatalf("first register: %v", err)
	}
	if _, err := capped.Register(ctx, "second@example.com", password); !errors.Is(err, services.ErrAccountLimitReached) {
		t.Fatalf("second register: err = %v, want ErrAccountLimitReached", err)
	}

	open := newAuthService(store, config.Config{SessionTTL: time.Hour, MaxSessionsPerAccount: 2})
	if _, err := open.Register(ctx, "second@example.com", password); err != nil {
		t.Fatalf("an uncapped register: %v", err)
	}
}

// The serve path's AuthService must carry MAX_SESSIONS_PER_ACCOUNT, not the
// service default: with a cap of 2 the third sign-in revokes the first.
func TestNewAuthServiceAppliesTheConfiguredSessionCap(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(filepath.Join(t.TempDir(), "wiring.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	if err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	auth := newAuthService(store, config.Config{SessionTTL: time.Hour, MaxSessionsPerAccount: 2})
	const login, password = "owner@example.com", "correct horse battery staple"
	first, err := auth.Register(ctx, login, password)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	for i := range 2 {
		if _, err := auth.Login(ctx, login, password); err != nil {
			t.Fatalf("login %d: %v", i, err)
		}
	}

	if _, err := auth.Authenticate(ctx, first.SessionToken); err == nil {
		t.Fatal("expected the first session revoked past a cap of 2")
	}
}

// The serve path must hand SESSION_IDLE_TTL to the store, which every session
// guard and Authenticate read; a store left at its zero default would silently
// run without an idle bound.
func TestNewAuthServiceAppliesTheConfiguredIdleBound(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "wiring-idle.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})

	newAuthService(store, config.Config{SessionTTL: time.Hour, SessionIdleTTL: 45 * time.Minute, MaxSessionsPerAccount: 2})
	if got := store.SessionIdleTTL(); got != 45*time.Minute {
		t.Fatalf("store idle bound = %s, want 45m0s", got)
	}
}
