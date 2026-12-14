package services

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func rekeyInputWithFingerprint(fingerprint string) PutRecoveryKeyPackageInput {
	input := validRecoveryKeyPackageInput()
	input.PhraseFingerprintHex = fingerprint
	return input
}

// TestReplaceManagedRecoveryKeyPackageRequiresAPrecondition: a bridge re-key
// that carries neither expected_phrase_fingerprint_hex nor expect_absent is
// refused as ErrInvalidRecoveryPackage before any store call, so the stored
// package is unchanged and an absent account is not even looked up; both
// preconditions at once stay refused.
func TestReplaceManagedRecoveryKeyPackageRequiresAPrecondition(t *testing.T) {
	store := openTestStore(t)
	bridgeService := NewManagedBridgeService(store, NewAuthService(store, 24*time.Hour))
	ctx := context.Background()
	const accountID = "managedacct1234"
	stored := strings.Repeat("c", 16)

	if _, err := bridgeService.CreateManagedSession(ctx, accountID); err != nil {
		t.Fatalf("mint managed session: %v", err)
	}
	if err := bridgeService.ReplaceManagedRecoveryKeyPackage(ctx, accountID, rekeyInputWithFingerprint(stored), nil, true); err != nil {
		t.Fatalf("first put: %v", err)
	}

	replacement := rekeyInputWithFingerprint(strings.Repeat("d", 16))
	if err := bridgeService.ReplaceManagedRecoveryKeyPackage(ctx, accountID, replacement, nil, false); !errors.Is(err, ErrInvalidRecoveryPackage) {
		t.Fatalf("expected ErrInvalidRecoveryPackage without a precondition, got %v", err)
	}
	if err := bridgeService.ReplaceManagedRecoveryKeyPackage(ctx, "neverexisted1234", replacement, nil, false); !errors.Is(err, ErrInvalidRecoveryPackage) {
		t.Fatalf("expected the precondition refused before the account lookup, got %v", err)
	}
	both := stored
	if err := bridgeService.ReplaceManagedRecoveryKeyPackage(ctx, accountID, replacement, &both, true); !errors.Is(err, ErrInvalidRecoveryPackage) {
		t.Fatalf("expected both preconditions refused, got %v", err)
	}

	got, err := store.GetRecoveryKeyPackage(ctx, accountID)
	if err != nil || got.PhraseFingerprintHex != stored {
		t.Fatalf("expected the stored package unchanged (%q), got %q err=%v", stored, got.PhraseFingerprintHex, err)
	}

	if err := bridgeService.ReplaceManagedRecoveryKeyPackage(ctx, accountID, replacement, &stored, false); err != nil {
		t.Fatalf("expected the fingerprint precondition to replace, got %v", err)
	}
}
