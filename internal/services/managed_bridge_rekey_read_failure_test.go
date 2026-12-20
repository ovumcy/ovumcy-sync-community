package services

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestReplaceManagedRecoveryKeyPackageSurfacesAStoreReadFailure: when the
// fingerprint-conditioned re-key cannot read the stored package for a reason
// other than "none stored", the store error is returned as is, never mapped to
// not-found or conflict, and nothing is written.
func TestReplaceManagedRecoveryKeyPackageSurfacesAStoreReadFailure(t *testing.T) {
	store, dbPath := openFileBackedTestStore(t)
	bridgeService := NewManagedBridgeService(store, NewAuthService(store, 24*time.Hour))
	ctx := context.Background()
	const accountID = "managedacct5678"

	if _, err := bridgeService.CreateManagedSession(ctx, accountID); err != nil {
		t.Fatalf("mint managed session: %v", err)
	}
	dropTable(t, dbPath, "recovery_key_packages")

	expected := strings.Repeat("c", 16)
	err := bridgeService.ReplaceManagedRecoveryKeyPackage(
		ctx, accountID, rekeyInputWithFingerprint(strings.Repeat("d", 16)), &expected, false,
	)
	if err == nil {
		t.Fatal("expected the store read failure to surface, got nil")
	}
	if errors.Is(err, ErrManagedAccountNotFound) || errors.Is(err, ErrRecoveryKeyConflict) {
		t.Fatalf("expected the raw store error, got a mapped answer: %v", err)
	}
}
