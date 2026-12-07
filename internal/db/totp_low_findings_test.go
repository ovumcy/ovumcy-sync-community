package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

func pendingEnrollmentCount(t *testing.T, store *Store, accountID string) (count int, present bool) {
	t.Helper()
	rows, err := store.db.QueryContext(context.Background(),
		`SELECT failed_attempts FROM totp_failure_windows WHERE account_id = ?`, accountID)
	if err != nil {
		t.Fatalf("read lifetime count: %v", err)
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		if err := rows.Scan(&count); err != nil {
			t.Fatalf("scan lifetime count: %v", err)
		}
		return count, true
	}
	return 0, false
}

// A challenge that spent its wrong-code ceiling consumes nothing and mints no
// session, even when the best-effort burn that should have deleted it failed.
func TestConsumeTOTPChallengeRefusesAnExhaustedChallenge(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	seedGuardAccount(t, store, "guard-account")
	const ceiling = 5
	for _, hash := range []string{"under", "exhausted"} {
		if err := store.UpsertTOTPChallenge(ctx, guardChallenge("guard-account", hash)); err != nil {
			t.Fatalf("seed challenge: %v", err)
		}
	}
	for range ceiling - 1 {
		if _, err := store.IncrementTOTPChallengeFailedAttempts(ctx, "under"); err != nil {
			t.Fatalf("increment: %v", err)
		}
	}
	for range ceiling {
		if _, err := store.IncrementTOTPChallengeFailedAttempts(ctx, "exhausted"); err != nil {
			t.Fatalf("increment: %v", err)
		}
	}

	if err := store.ConsumeTOTPChallengeAndCreateSession(ctx, "exhausted", guardSession("guard-account", "burnt-session"), testMaxSessions, ceiling); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an exhausted challenge must not be consumed, got %v", err)
	}
	if _, err := store.FindSessionByTokenHash(ctx, "burnt-session"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an exhausted challenge minted a session: %v", err)
	}
	if _, err := store.FindTOTPChallengeByHash(ctx, "exhausted"); err != nil {
		t.Fatalf("the refused consume must leave the challenge row alone: %v", err)
	}
	if err := store.ConsumeTOTPChallengeAndCreateSession(ctx, "under", guardSession("guard-account", "ok-session"), testMaxSessions, ceiling); err != nil {
		t.Fatalf("a challenge one wrong code under the ceiling must still consume: %v", err)
	}
}

// Storing a new pending secret restarts its lifetime guess count in the same
// transaction; a refused store (TOTP already on) leaves the count alone.
func TestStorePendingTOTPSecretResetsTheLifetimeCountWithTheWrite(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	seedLateBodyAccount(t, store, "late-account")
	now := time.Now().UTC()

	if err := store.StorePendingTOTPSecret(ctx, "late-account", "verified-hash", "late-account-live", "first-secret"); err != nil {
		t.Fatalf("store first secret: %v", err)
	}
	for range 4 {
		if reserved, err := store.ReservePendingEnrollmentTOTPAttempt(ctx, "late-account", now, 10); err != nil || !reserved {
			t.Fatalf("reserve: reserved=%v err=%v", reserved, err)
		}
	}
	if count, _ := pendingEnrollmentCount(t, store, "late-account"); count != 4 {
		t.Fatalf("seeded count = %d, want 4", count)
	}

	// A stale write (wrong verified hash) changes nothing, the count included.
	if err := store.StorePendingTOTPSecret(ctx, "late-account", "other-hash", "late-account-live", "stale"); !errors.Is(err, ErrPasswordChanged) {
		t.Fatalf("expected ErrPasswordChanged, got %v", err)
	}
	if count, _ := pendingEnrollmentCount(t, store, "late-account"); count != 4 {
		t.Fatalf("a refused store changed the count to %d", count)
	}

	if err := store.StorePendingTOTPSecret(ctx, "late-account", "verified-hash", "late-account-live", "second-secret"); err != nil {
		t.Fatalf("store second secret: %v", err)
	}
	if count, present := pendingEnrollmentCount(t, store, "late-account"); present {
		t.Fatalf("the new secret inherited a lifetime count of %d", count)
	}
}

func TestReleasePendingEnrollmentTOTPAttemptGivesBackOneSlotWithinTheCap(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	createWindowTestAccount(t, store, "release-account")
	now := time.Now().UTC()

	// Nothing reserved: nothing to release, and no row appears.
	if err := store.ReleasePendingEnrollmentTOTPAttempt(ctx, "release-account", 3); err != nil {
		t.Fatalf("release on empty: %v", err)
	}
	if _, present := pendingEnrollmentCount(t, store, "release-account"); present {
		t.Fatal("release created a row")
	}

	for range 2 {
		if _, err := store.ReservePendingEnrollmentTOTPAttempt(ctx, "release-account", now, 3); err != nil {
			t.Fatalf("reserve: %v", err)
		}
	}
	if err := store.ReleasePendingEnrollmentTOTPAttempt(ctx, "release-account", 3); err != nil {
		t.Fatalf("release: %v", err)
	}
	if count, _ := pendingEnrollmentCount(t, store, "release-account"); count != 1 {
		t.Fatalf("count after one release = %d, want 1", count)
	}

	// A spent budget (count past the cap) stays spent.
	for range 4 {
		_, _ = store.ReservePendingEnrollmentTOTPAttempt(ctx, "release-account", now, 3)
	}
	if count, _ := pendingEnrollmentCount(t, store, "release-account"); count != 4 {
		t.Fatalf("spent count = %d, want 4", count)
	}
	if err := store.ReleasePendingEnrollmentTOTPAttempt(ctx, "release-account", 3); err != nil {
		t.Fatalf("release on spent: %v", err)
	}
	if count, _ := pendingEnrollmentCount(t, store, "release-account"); count != 4 {
		t.Fatalf("release moved a spent count to %d", count)
	}
}

func TestReleasePendingEnrollmentTOTPAttemptSurfacesStoreErrors(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	dropTable(t, dbPath, "totp_failure_windows")
	if err := store.ReleasePendingEnrollmentTOTPAttempt(context.Background(), "any", 3); err == nil {
		t.Fatal("expected the dropped table to fail the release")
	}
}
