package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// A mint carrying authorizedAt for an account that is gone (lapsed and swept,
// purged, or never created) is ErrNotFound, never a revoke refusal.
func TestManagedMintWithAuthorizedAtOnAMissingAccountIsNotFound(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	err := store.CreateSessionForUnlapsedManagedAccount(ctx, models.Session{
		ID:         "missing-stamp-session",
		AccountID:  "managed-missing-stamp",
		TokenHash:  "missing-stamp-token",
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(time.Hour),
	}, 10, &now)
	if !errors.Is(err, ErrNotFound) || errors.Is(err, ErrManagedAuthorizationRevoked) {
		t.Fatalf("mint on a missing account: want ErrNotFound, got %v", err)
	}
}

// The stamped revoke surfaces a failing begin or stamp write and deletes no
// session when the stamp cannot be written.
func TestDeleteManagedAccountSessionsSurfacesStoreFailures(t *testing.T) {
	ctx := context.Background()
	asOf := time.Now().UTC()

	t.Run("begin", func(t *testing.T) {
		store, _ := newFileBackedTestStore(t)
		if err := store.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
		if err := store.DeleteManagedAccountSessions(ctx, "managed-closed", &asOf); err == nil {
			t.Fatal("expected a begin error on a closed store")
		}
	})

	t.Run("stamp", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		seedSessionRevokeAccount(t, store, "managed-stamp-fault", "managed")
		failAccountsUpdates(t, dbPath)
		if err := store.DeleteManagedAccountSessions(ctx, "managed-stamp-fault", &asOf); err == nil {
			t.Fatal("expected the stamp write to fail")
		}
		if _, err := store.FindSessionByTokenHash(ctx, "managed-stamp-fault-token-hash-a"); err != nil {
			t.Fatalf("a failed stamp must delete no session, got %v", err)
		}
	})

	t.Run("tombstone", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		seedSessionRevokeAccount(t, store, "managed-tombstone-fault", "managed")
		dropTable(t, dbPath, "managed_revoke_tombstones")
		if err := store.DeleteManagedAccountSessions(ctx, "managed-tombstone-fault", &asOf); err == nil {
			t.Fatal("expected the tombstone write to fail")
		}
		if _, err := store.FindSessionByTokenHash(ctx, "managed-tombstone-fault-token-hash-a"); err != nil {
			t.Fatalf("a failed tombstone write must delete no session, got %v", err)
		}
	})
}
