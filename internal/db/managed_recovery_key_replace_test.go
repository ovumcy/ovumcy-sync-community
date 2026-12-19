package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

func testRecoveryKeyPackage(accountID, fingerprint string) models.RecoveryKeyPackage {
	return models.RecoveryKeyPackage{
		AccountID:            accountID,
		Algorithm:            "xchacha20poly1305",
		KDF:                  "bip39_seed_hkdf_sha256",
		MnemonicWordCount:    12,
		WrapNonceHex:         strings.Repeat("a", 48),
		WrappedMasterKeyHex:  strings.Repeat("b", 96),
		PhraseFingerprintHex: fingerprint,
		UpdatedAt:            time.Now().UTC(),
	}
}

// replaceExpectingFingerprint replaces with an expected package that is
// testRecoveryKeyPackage(account, fingerprint): the seeded shape of the tests.
func replaceExpectingFingerprint(store *Store, ctx context.Context, pkg models.RecoveryKeyPackage, fingerprint string) error {
	return store.ReplaceManagedRecoveryKeyPackageExpecting(ctx, pkg, testRecoveryKeyPackage(pkg.AccountID, fingerprint))
}

// TestReplaceManagedRecoveryKeyPackageScopesToManagedAccounts: the bridge
// re-key replaces a managed account's package, while a self-hosted account
// whose stored fingerprint matches the expectation and an absent one both
// answer ErrNotFound and write nothing.
func TestReplaceManagedRecoveryKeyPackageScopesToManagedAccounts(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	stored := strings.Repeat("c", 16)
	createLapseTestAccount(t, store, "managed-account", "managed")
	createLapseTestAccount(t, store, "self-hosted", "self_hosted")
	for _, id := range []string{"managed-account", "self-hosted"} {
		if _, err := store.UpsertRecoveryKeyPackage(ctx, testRecoveryKeyPackage(id, stored)); err != nil {
			t.Fatalf("seed %s package: %v", id, err)
		}
	}

	if err := replaceExpectingFingerprint(store, ctx, testRecoveryKeyPackage("managed-account", strings.Repeat("d", 16)), stored); err != nil {
		t.Fatalf("replace managed-account: %v", err)
	}
	if got, err := store.GetRecoveryKeyPackage(ctx, "managed-account"); err != nil || got.PhraseFingerprintHex != strings.Repeat("d", 16) {
		t.Fatalf("expected the replaced package, got %+v, %v", got, err)
	}

	for _, id := range []string{"self-hosted", "absent-account"} {
		if err := replaceExpectingFingerprint(store, ctx, testRecoveryKeyPackage(id, strings.Repeat("d", 16)), stored); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: expected ErrNotFound, got %v", id, err)
		}
	}
	if got, err := store.GetRecoveryKeyPackage(ctx, "self-hosted"); err != nil || got.PhraseFingerprintHex != stored {
		t.Fatalf("expected the self-hosted package untouched, got %+v, %v", got, err)
	}
	if _, err := store.GetRecoveryKeyPackage(ctx, "absent-account"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected no package for the absent account, got %v", err)
	}
}

// TestReplaceManagedRecoveryKeyPackageRepeatKeepsUpdatedAt: a retried re-key
// with the stored content writes nothing, so updated_at still marks the last
// real change; a different package moves it.
func TestReplaceManagedRecoveryKeyPackageRepeatKeepsUpdatedAt(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	createLapseTestAccount(t, store, "managed-account", "managed")

	seed := testRecoveryKeyPackage("managed-account", strings.Repeat("c", 16))
	if _, err := store.UpsertRecoveryKeyPackage(ctx, seed); err != nil {
		t.Fatalf("seed package: %v", err)
	}
	first := testRecoveryKeyPackage("managed-account", strings.Repeat("d", 16))
	first.UpdatedAt = time.Now().UTC().Add(-time.Hour)
	if err := replaceExpectingFingerprint(store, ctx, first, seed.PhraseFingerprintHex); err != nil {
		t.Fatalf("first re-key: %v", err)
	}
	repeat := first
	repeat.UpdatedAt = time.Now().UTC()
	if err := replaceExpectingFingerprint(store, ctx, repeat, seed.PhraseFingerprintHex); err != nil {
		t.Fatalf("repeat re-key: %v", err)
	}
	stored, err := store.GetRecoveryKeyPackage(ctx, "managed-account")
	if err != nil || !stored.UpdatedAt.Equal(first.UpdatedAt) {
		t.Fatalf("expected the repeat to keep updated_at %v, got %+v, %v", first.UpdatedAt, stored, err)
	}

	changed := testRecoveryKeyPackage("managed-account", strings.Repeat("e", 16))
	if err := replaceExpectingFingerprint(store, ctx, changed, first.PhraseFingerprintHex); err != nil {
		t.Fatalf("changed re-key: %v", err)
	}
	stored, err = store.GetRecoveryKeyPackage(ctx, "managed-account")
	if err != nil || stored.PhraseFingerprintHex != strings.Repeat("e", 16) || !stored.UpdatedAt.Equal(changed.UpdatedAt) {
		t.Fatalf("expected the changed package and its updated_at, got %+v, %v", stored, err)
	}
}

func TestReplaceManagedRecoveryKeyPackageStoreFailures(t *testing.T) {
	ctx := context.Background()
	expected := strings.Repeat("c", 16)

	closed := openTestStore(t)
	_ = closed.Close()
	if err := replaceExpectingFingerprint(closed, ctx, testRecoveryKeyPackage("managed-account", strings.Repeat("d", 16)), expected); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("expected a begin error on a closed store, got %v", err)
	}

	// No accounts table: the managed-account lookup itself fails, which must
	// surface as a store error, never as the not-found answer.
	empty, emptyPath := newFileBackedTestStore(t)
	dropTable(t, emptyPath, "accounts")
	err := replaceExpectingFingerprint(empty, ctx, testRecoveryKeyPackage("managed-account", strings.Repeat("d", 16)), expected)
	if err == nil || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "find managed account") {
		t.Fatalf("expected the lookup error to surface, got %v", err)
	}
}
