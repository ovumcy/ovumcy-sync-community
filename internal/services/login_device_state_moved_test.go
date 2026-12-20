package services

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// deviceBucket stands in for the account-wide device login budget: a fixed
// capacity, a charge per admitted attempt, and a refund that returns a slot at
// most once.
type deviceBucket struct {
	capacity int
	used     int
}

func (b *deviceBucket) gate(string) (func(), bool) {
	if b.used >= b.capacity {
		return func() {}, false
	}
	b.used++
	var once sync.Once
	return func() { once.Do(func() { b.used-- }) }, true
}

// TestDeviceLoginStateMoveDoesNotSpendTheDeviceBudget: a concurrent rehash
// lands between the verify and the session insert, so the first pass ends in
// errLoginStateMoved and LoginFromDevice verifies again. With room for one
// attempt only, the right password must still sign in and leave the bucket
// uncharged: the moved pass was not a guess.
func TestDeviceLoginStateMoveDoesNotSpendTheDeviceBudget(t *testing.T) {
	store := openTestStore(t)
	auth := NewAuthService(store, time.Hour)
	ctx := context.Background()
	const password = "correct horse battery staple"
	registered, err := auth.Register(ctx, "twins@example.com", password)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	legacyHash := seedLegacyPasswordHash(t, store, registered.AccountID, password)
	syncService := NewSyncService(store, SyncOptions{MaxDevices: 5, MaxBlobBytes: 1024})
	if _, err := syncService.AttachDevice(ctx, registered.AccountID, "device-abcd1234", "phone"); err != nil {
		t.Fatalf("attach device: %v", err)
	}

	bucket := &deviceBucket{capacity: 1}
	auth.SetDeviceLoginGate(bucket.gate)
	rehashes := 0
	auth.rehashPassword = func(p string) (string, error) {
		rehashes++
		winnerHash, err := security.HashPassword(p)
		if err != nil {
			return "", err
		}
		if err := store.UpgradeAccountPasswordHash(ctx, registered.AccountID, legacyHash, winnerHash); err != nil {
			t.Fatalf("concurrent winner's upgrade: %v", err)
		}
		return security.HashPassword(p)
	}

	result, err := auth.LoginFromDevice(ctx, "twins@example.com", password, "device-abcd1234")
	if err != nil || result.SessionToken == "" {
		t.Fatalf("a right password after a state move must sign in: %+v, %v", result, err)
	}
	if rehashes != 1 {
		t.Fatalf("the state move was not forced: %d rehashes, want 1", rehashes)
	}
	if bucket.used != 0 {
		t.Fatalf("device bucket holds %d charges after a success, want 0", bucket.used)
	}
}

// TestDeviceLoginStateMoveOnTheChallengePathKeepsOneCharge: the same race on a
// TOTP account ends in a challenge. The moved pass is refunded and the pass
// that issues the challenge keeps its slot, so a one-slot bucket admits the
// retry and ends charged exactly once.
func TestDeviceLoginStateMoveOnTheChallengePathKeepsOneCharge(t *testing.T) {
	auth, totp, now := fixedTOTPClock(t)
	ctx := context.Background()
	accountID, _, _, _ := enrollTOTP(t, auth, totp, now)
	const password = "correct horse battery staple"
	legacyHash := seedLegacyPasswordHash(t, auth.store, accountID, password)
	syncService := NewSyncService(auth.store, SyncOptions{MaxDevices: 5, MaxBlobBytes: 1024})
	if _, err := syncService.AttachDevice(ctx, accountID, "device-abcd1234", "phone"); err != nil {
		t.Fatalf("attach device: %v", err)
	}

	bucket := &deviceBucket{capacity: 1}
	auth.SetDeviceLoginGate(bucket.gate)
	rehashes := 0
	auth.rehashPassword = func(p string) (string, error) {
		rehashes++
		winnerHash, err := security.HashPassword(p)
		if err != nil {
			return "", err
		}
		if err := auth.store.UpgradeAccountPasswordHash(ctx, accountID, legacyHash, winnerHash); err != nil {
			t.Fatalf("concurrent winner's upgrade: %v", err)
		}
		return security.HashPassword(p)
	}

	result, err := auth.LoginFromDevice(ctx, "owner@example.com", password, "device-abcd1234")
	if err != nil || result.TOTPChallenge == nil || result.SessionToken != "" {
		t.Fatalf("expected a challenge after the state move: %+v, %v", result, err)
	}
	if rehashes != 1 {
		t.Fatalf("the state move was not forced: %d rehashes, want 1", rehashes)
	}
	if bucket.used != 1 {
		t.Fatalf("device bucket holds %d charges after a challenge, want 1", bucket.used)
	}
}
