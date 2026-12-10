package services

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestPrunedTombstoneOrdersNoAcceptedMint pins the prune to the mint bound on
// one clock: a tombstone the sweep drops would only refuse mints the age
// bound refuses anyway, and the newest tombstone it keeps still refuses a
// mint authorized at its stamp.
func TestPrunedTombstoneOrdersNoAcceptedMint(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	clock := func() time.Time { return now }

	bridge := NewManagedBridgeService(store, NewAuthService(store, 24*time.Hour))
	bridge.now = clock
	sweep := NewExpiredRowsSweepService(store)
	sweep.now = clock

	pruned := now.Add(-ManagedAuthorizationMaxAge - tombstonePruneMargin - time.Nanosecond)
	kept := now.Add(-ManagedAuthorizationMaxAge + time.Nanosecond)
	if err := store.DeleteManagedAccountSessions(ctx, "managedprunedid", &pruned); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := store.DeleteManagedAccountSessions(ctx, "managedkeptid01", &kept); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if result, err := sweep.Run(ctx, 0); err != nil || result.RevokeTombstones != 1 {
		t.Fatalf("sweep: %+v, %v; want one tombstone pruned", result, err)
	}

	if _, err := bridge.CreateManagedSessionAuthorizedAt(ctx, "managedprunedid", &pruned); !errors.Is(err, ErrInvalidManagedInstant) {
		t.Fatalf("mint at the pruned stamp: want ErrInvalidManagedInstant, got %v", err)
	}
	if _, err := bridge.CreateManagedSessionAuthorizedAt(ctx, "managedkeptid01", &kept); !errors.Is(err, ErrManagedAuthorizationRevoked) {
		t.Fatalf("mint at the kept stamp: want ErrManagedAuthorizationRevoked, got %v", err)
	}
}
