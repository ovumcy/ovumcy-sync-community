package db

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func bindExpectedFingerprint(t *testing.T, store *Store, tokenHash, fingerprint string) {
	t.Helper()
	if _, err := store.db.Exec(`UPDATE sessions SET expected_phrase_fingerprint_hex = ? WHERE token_hash = ?`, fingerprint, tokenHash); err != nil {
		t.Fatalf("bind expected fingerprint: %v", err)
	}
}

// A first package stored through a session that ovumcy-managed bound to
// another phrase fingerprint is a revoked phrase coming back after a lapse
// erase: refused, nothing written, on both first-put routes.
func TestFirstPackageForSessionHonoursTheExpectedFingerprint(t *testing.T) {
	ctx := context.Background()
	stale := stepUpTestPackage("account-target")
	current := stale
	current.PhraseFingerprintHex = strings.Repeat("e", 16)

	t.Run("insert", func(t *testing.T) {
		store := rekeyTestStore(t)
		bindExpectedFingerprint(t, store, "caller", current.PhraseFingerprintHex)
		if _, err := store.InsertRecoveryKeyPackageForSession(ctx, stale, "caller"); !errors.Is(err, ErrRecoveryKeyConflict) {
			t.Fatalf("stale first package: expected ErrRecoveryKeyConflict, got %v", err)
		}
		assertRekeyRows(t, store, "", 0, "")
		if _, err := store.InsertRecoveryKeyPackageForSession(ctx, current, "caller"); err != nil {
			t.Fatalf("current first package: %v", err)
		}
		assertRekeyRows(t, store, current.PhraseFingerprintHex, 0, "")
	})

	t.Run("rekey", func(t *testing.T) {
		store := rekeyTestStore(t)
		bindExpectedFingerprint(t, store, "caller", current.PhraseFingerprintHex)
		first := RekeyGuard{Mode: RekeyFirstManaged, SessionTokenHash: "caller"}
		if _, err := store.ReplaceRecoveryKeyAndBlobForSession(ctx, stale, rekeyBlob(10, "stale"), first, noGenerationCeiling, 0); !errors.Is(err, ErrRecoveryKeyConflict) {
			t.Fatalf("stale first rekey: expected ErrRecoveryKeyConflict, got %v", err)
		}
		assertRekeyRows(t, store, "", 0, "")
		if _, err := store.ReplaceRecoveryKeyAndBlobForSession(ctx, current, rekeyBlob(10, "current"), first, noGenerationCeiling, 0); err != nil {
			t.Fatalf("current first rekey: %v", err)
		}
		assertRekeyRows(t, store, current.PhraseFingerprintHex, 10, "current")
	})

	// While sync holds a package it is the authority: an identical re-put
	// answers the stored row, another package the existing overwrite refusal.
	t.Run("stored package wins", func(t *testing.T) {
		store := rekeyTestStore(t)
		if _, err := store.InsertRecoveryKeyPackageForSession(ctx, stale, "caller"); err != nil {
			t.Fatalf("seed stored package: %v", err)
		}
		bindExpectedFingerprint(t, store, "caller", current.PhraseFingerprintHex)
		if _, err := store.InsertRecoveryKeyPackageForSession(ctx, stale, "caller"); err != nil {
			t.Fatalf("identical re-put: %v", err)
		}
		other := stale
		other.PhraseFingerprintHex = strings.Repeat("9", 16)
		if _, err := store.InsertRecoveryKeyPackageForSession(ctx, other, "caller"); !errors.Is(err, ErrConflict) {
			t.Fatalf("other package: expected ErrConflict, got %v", err)
		}
		assertRekeyRows(t, store, stale.PhraseFingerprintHex, 0, "")
	})
}
