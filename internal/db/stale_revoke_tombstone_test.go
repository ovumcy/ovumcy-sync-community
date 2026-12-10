package db

import (
	"context"
	"testing"
	"time"
)

// Only tombstones stamped strictly before the cutoff go, at most limit a call.
func TestDeleteStaleRevokeTombstonesDeletesOnlyOlderRowsWithinLimit(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	cutoff := time.Now().UTC().Add(-time.Hour)
	for i, stamp := range []time.Time{cutoff.Add(-2 * time.Second), cutoff.Add(-time.Second), cutoff, cutoff.Add(time.Second)} {
		seedRevokeTombstone(t, store, "managed-stale-"+string(rune('a'+i)), stamp.UnixNano())
	}

	if deleted, err := store.DeleteStaleRevokeTombstones(ctx, cutoff, 1); err != nil || deleted != 1 {
		t.Fatalf("first batch: deleted %d, err %v; want 1", deleted, err)
	}
	if deleted, err := store.DeleteStaleRevokeTombstones(ctx, cutoff, 0); err != nil || deleted != 1 {
		t.Fatalf("second batch: deleted %d, err %v; want 1", deleted, err)
	}
	for _, id := range []string{"managed-stale-c", "managed-stale-d"} {
		if rows := countAccountRows(t, store, "managed_revoke_tombstones", id); rows != 1 {
			t.Fatalf("%s: rows = %d, want the tombstone at or after the cutoff kept", id, rows)
		}
	}
}

func TestDeleteStaleRevokeTombstonesSurfacesStoreErrors(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	dropTable(t, dbPath, "managed_revoke_tombstones")
	if _, err := store.DeleteStaleRevokeTombstones(context.Background(), time.Now(), 10); err == nil {
		t.Fatal("expected an error with the table gone")
	}
}
