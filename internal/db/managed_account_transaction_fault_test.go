package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

// accountRowCounts is the account row itself plus the row count of every
// per-account table: what a transaction that fails partway must leave exactly
// as it found it.
func accountRowCounts(t *testing.T, store *Store, accountID string) map[string]int {
	t.Helper()
	counts := map[string]int{}
	var accounts int
	if err := store.db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM accounts WHERE id = ?`, accountID,
	).Scan(&accounts); err != nil {
		t.Fatalf("count accounts row: %v", err)
	}
	counts["accounts"] = accounts
	for _, table := range accountChildTables {
		counts[table] = countAccountRows(t, store, table, accountID)
	}
	return counts
}

func assertRowCountsUnchanged(t *testing.T, label string, before, after map[string]int) {
	t.Helper()
	for table, want := range before {
		if want == 0 {
			t.Fatalf("%s: the seed holds no %s row, so a partial commit there would go unnoticed", label, table)
		}
		if after[table] != want {
			t.Fatalf("%s: %s rows = %d after the failed transaction, want %d (a partial commit)", label, table, after[table], want)
		}
	}
}

// TestDeleteManagedAccountFailureMidEraseCommitsNothing injects a fault into
// the third child delete (encrypted_blobs): the sessions and devices deletes
// ahead of it have already run inside the transaction, and none of them may
// survive the failure.
func TestDeleteManagedAccountFailureMidEraseCommitsNothing(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	ctx := context.Background()
	const accountID = "managed-purge-fault"
	seedSessionRevokeAccount(t, store, accountID, "managed")
	before := accountRowCounts(t, store, accountID)

	failDeletesOn(t, dbPath, "encrypted_blobs")

	err := store.DeleteManagedAccount(ctx, accountID)
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("expected the injected delete failure, got %v", err)
	}
	assertRowCountsUnchanged(t, "bridge purge", before, accountRowCounts(t, store, accountID))
}

// TestDeleteLapsedManagedAccountFailureMidEraseCommitsNothing is the same
// fault for the sweep's erase: the account is past its grace period, so only
// the failing delete stands between it and the erase.
func TestDeleteLapsedManagedAccountFailureMidEraseCommitsNothing(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	ctx := context.Background()
	const accountID = "managed-sweep-fault"
	seedSessionRevokeAccount(t, store, accountID, "managed")
	before := accountRowCounts(t, store, accountID)

	failDeletesOn(t, dbPath, "encrypted_blobs")

	// The seed lapsed the account two hours ago, so a cutoff of now makes it
	// eligible.
	err := store.DeleteLapsedManagedAccount(ctx, accountID, time.Now().UTC())
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("expected the injected delete failure, got %v", err)
	}
	assertRowCountsUnchanged(t, "lapsed sweep", before, accountRowCounts(t, store, accountID))
}

// TestApplyEntitlementSignalLapseFailureRevokingSessionsCommitsNothing injects
// a fault into the session revocation that follows the lapse write: the lapse
// (premium_active, lapsed_at, the ordering point) must roll back with it.
func TestApplyEntitlementSignalLapseFailureRevokingSessionsCommitsNothing(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	ctx := context.Background()
	const accountID = "managed-lapse-fault"
	seedSessionRevokeAccount(t, store, accountID, "managed")

	read := func() (string, string, int) {
		var lapsedAt, signalAsOf string
		var premium int
		if err := store.db.QueryRowContext(ctx,
			`SELECT COALESCE(lapsed_at, ''), COALESCE(entitlement_signal_as_of, ''), premium_active FROM accounts WHERE id = ?`,
			accountID,
		).Scan(&lapsedAt, &signalAsOf, &premium); err != nil {
			t.Fatalf("read lapse state: %v", err)
		}
		return lapsedAt, signalAsOf, premium
	}
	lapsedBefore, signalBefore, premiumBefore := read()
	if premiumBefore != 1 {
		t.Fatalf("seed must leave premium_active set so a committed lapse is visible, got %d", premiumBefore)
	}
	before := accountRowCounts(t, store, accountID)

	failDeletesOn(t, dbPath, "sessions")

	now := time.Now().UTC()
	err := store.ApplyEntitlementSignal(ctx, accountID, EntitlementSignal{
		Active:     false,
		AsOf:       now,
		ReceivedAt: now,
	})
	if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrStaleEntitlementSignal) {
		t.Fatalf("expected the injected session-delete failure, got %v", err)
	}

	lapsedAfter, signalAfter, premiumAfter := read()
	if lapsedAfter != lapsedBefore || signalAfter != signalBefore || premiumAfter != premiumBefore {
		t.Fatalf("lapse write survived a failed session revocation: lapsed_at %q->%q, as_of %q->%q, premium_active %d->%d",
			lapsedBefore, lapsedAfter, signalBefore, signalAfter, premiumBefore, premiumAfter)
	}
	assertRowCountsUnchanged(t, "lapse signal", before, accountRowCounts(t, store, accountID))
}
