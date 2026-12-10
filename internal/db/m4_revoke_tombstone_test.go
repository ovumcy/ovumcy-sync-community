package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// A stamped revoke for an id with no account yet is remembered: the mint that
// creates the account later is still ordered against it, and an erase of the
// account clears the tombstone with the rest.
func TestRevokeBeforeTheAccountExistsStillOrdersTheFirstMint(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	const accountID = "managed-revoked-before-first-mint"
	now := time.Now().UTC()
	revokedAt := now.Add(-time.Minute)

	if err := store.DeleteManagedAccountSessions(ctx, accountID, &revokedAt); err != nil {
		t.Fatalf("revoke for an absent account: %v", err)
	}
	if rows := countAccountRows(t, store, "managed_revoke_tombstones", accountID); rows != 1 {
		t.Fatalf("tombstone rows = %d, want 1", rows)
	}
	older := revokedAt.Add(-time.Minute)
	if err := store.DeleteManagedAccountSessions(ctx, accountID, &older); err != nil {
		t.Fatalf("older revoke for an absent account: %v", err)
	}

	if _, err := store.UpsertManagedAccount(ctx, models.Account{
		ID:           accountID,
		Login:        "managed:" + accountID,
		PasswordHash: "!",
		Mode:         "managed",
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("create managed account: %v", err)
	}
	mint := func(id string, authorizedAt *time.Time) error {
		return store.CreateSessionForUnlapsedManagedAccount(ctx, models.Session{
			ID:         id,
			AccountID:  accountID,
			TokenHash:  id + "-hash",
			CreatedAt:  now,
			LastSeenAt: now,
			ExpiresAt:  now.Add(time.Hour),
		}, 10, authorizedAt)
	}

	for _, authorized := range []time.Time{older, revokedAt} {
		if err := mint("refused-"+authorized.Format(time.RFC3339Nano), &authorized); !errors.Is(err, ErrManagedAuthorizationRevoked) {
			t.Fatalf("mint authorized at %v, revoke at %v: want ErrManagedAuthorizationRevoked, got %v", authorized, revokedAt, err)
		}
	}
	later := revokedAt.Add(time.Nanosecond)
	if err := mint("after-revoke", &later); err != nil {
		t.Fatalf("mint authorized after the revoke: %v", err)
	}
	if err := mint("unstamped", nil); err != nil {
		t.Fatalf("mint without authorized_at: %v", err)
	}

	if err := store.DeleteManagedAccount(ctx, accountID); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if rows := countAccountRows(t, store, "managed_revoke_tombstones", accountID); rows != 1 {
		t.Fatalf("tombstone rows after purge = %d, want 1", rows)
	}
}

// An id held by an account (self-hosted here) gets no tombstone: the stamp
// lives on a managed row, and a self-hosted one is never stamped.
func TestRevokeForAnExistingAccountWritesNoTombstone(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	account := seedFaultInjectionAccount(t, store, "self-hosted-revoke-target")
	asOf := time.Now().UTC()

	if err := store.DeleteManagedAccountSessions(ctx, account.ID, &asOf); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if rows := countAccountRows(t, store, "managed_revoke_tombstones", account.ID); rows != 0 {
		t.Fatalf("tombstone rows = %d, want 0", rows)
	}
}
