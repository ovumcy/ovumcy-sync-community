package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// TestAdvanceBlobAboveCeilingSurfacesAWriteFailure covers the successor
// statement's error branch: a failing UPDATE is a store error, not
// ErrStaleGeneration, and the stored row stays as it was.
func TestAdvanceBlobAboveCeilingSurfacesAWriteFailure(t *testing.T) {
	ctx := context.Background()
	store, dbPath := newFileBackedTestStore(t)
	account := seedFaultInjectionAccount(t, store, "account-successor-fault")
	seedBindingSession(t, store, account.ID, "successor-session")
	now := time.Now().UTC()

	const stored, ceiling = int64(1_000), int64(10)
	blob := models.EncryptedBlob{
		AccountID:      account.ID,
		SchemaVersion:  1,
		Generation:     stored,
		ChecksumSHA256: strings.Repeat("a", 64),
		Ciphertext:     []byte("ciphertext-stored"),
		CiphertextSize: len("ciphertext-stored"),
		UpdatedAt:      now,
	}
	if _, err := store.UpsertEncryptedBlob(ctx, "successor-session", noGenerationCeiling, blob); err != nil {
		t.Fatalf("seed blob above the ceiling: %v", err)
	}

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() {
		_ = raw.Close()
	}()
	if _, err := raw.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
		t.Fatalf("configure raw sqlite: %v", err)
	}
	if _, err := raw.Exec(`CREATE TRIGGER fail_blob_update BEFORE UPDATE ON encrypted_blobs BEGIN SELECT RAISE(ABORT, 'injected blob update failure'); END`); err != nil {
		t.Fatalf("install blob update trigger: %v", err)
	}

	next := blob
	next.Generation = stored + 1
	next.ChecksumSHA256 = strings.Repeat("b", 64)
	expected := stored
	_, err = store.UpsertEncryptedBlobExpecting(ctx, "successor-session", ceiling, next, &expected)
	if err == nil || errors.Is(err, ErrStaleGeneration) || errors.Is(err, ErrGenerationOutOfRange) {
		t.Fatalf("expected a store error from the successor write, got %v", err)
	}

	got, err := store.GetEncryptedBlob(ctx, account.ID)
	if err != nil {
		t.Fatalf("read blob: %v", err)
	}
	if got.Generation != stored {
		t.Fatalf("stored generation = %d after a failed write, want %d", got.Generation, stored)
	}
}
