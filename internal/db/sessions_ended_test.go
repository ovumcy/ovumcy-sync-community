package db

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

func observeSessionsEnded() (context.Context, *[]models.SessionsEnded) {
	seen := &[]models.SessionsEnded{}
	return WithSessionsEndedObserver(context.Background(), func(ended models.SessionsEnded) {
		*seen = append(*seen, ended)
	}), seen
}

func requireSessionsEnded(t *testing.T, seen []models.SessionsEnded, want ...models.SessionsEnded) {
	t.Helper()
	if !slices.Equal(seen, want) {
		t.Fatalf("noted %#v, want %#v", seen, want)
	}
}

func TestMakingRoomForADeviceIsNoted(t *testing.T) {
	store := openTestStore(t)
	const accountID = "acct-room"
	seedListedAccount(t, store, accountID)
	seedDeviceRow(t, store, accountID, "device-old-1", 3*time.Hour, 2*time.Hour)
	seedDeviceRow(t, store, accountID, "device-new-1", 2*time.Hour, time.Hour)
	seedChangePasswordSession(t, store, accountID, "joining")

	ctx, seen := observeSessionsEnded()
	if _, err := store.AttachDeviceForSession(ctx, bindingDevice(accountID, "device-join1"), 3, "joining"); err != nil {
		t.Fatalf("attach with room left: %v", err)
	}
	requireSessionsEnded(t, *seen)

	seedChangePasswordSession(t, store, accountID, "joining-too")
	if _, err := store.AttachDeviceForSession(ctx, bindingDevice(accountID, "device-join2"), 3, "joining-too"); err != nil {
		t.Fatalf("attach on a full account: %v", err)
	}
	requireSessionsEnded(t, *seen, models.SessionsEnded{AccountID: accountID, Reason: models.SessionsEndedByDeviceRoom, Sessions: 1})
}

func TestRemovingADeviceIsNoted(t *testing.T) {
	store := openTestStore(t)
	const accountID = "acct-removal"
	seedListedAccount(t, store, accountID)
	seedDeviceRow(t, store, accountID, "device-signed-in", 2*time.Hour, time.Hour)
	seedDeviceRow(t, store, accountID, "device-unused", 2*time.Hour, -1)
	seedChangePasswordSession(t, store, accountID, "owner")

	ctx, seen := observeSessionsEnded()
	for _, deviceID := range []string{"device-signed-in", "device-unused"} {
		if err := store.DeleteDevice(ctx, accountID, "owner", deviceID, false, "hash"); err != nil {
			t.Fatalf("remove %s: %v", deviceID, err)
		}
	}
	if err := store.DeleteDevice(ctx, accountID, "owner", "device-unknown", false, "hash"); err == nil {
		t.Fatal("removed a device that does not exist")
	}
	requireSessionsEnded(t, *seen,
		models.SessionsEnded{AccountID: accountID, Reason: models.SessionsEndedByRemoval, Sessions: 1},
		models.SessionsEnded{AccountID: accountID, Reason: models.SessionsEndedByRemoval, Sessions: 0},
	)
}

// Clearing away sessions that had expired anyway ends nobody's sign-in.
func TestTheSessionCapIsNotedOnlyForLiveSessions(t *testing.T) {
	store := openTestStore(t)
	const accountID = "capacct000001"
	seedGuardAccount(t, store, accountID)
	past := time.Now().UTC().Add(-time.Hour)
	if _, err := store.CreateSession(context.Background(), models.Session{
		ID: "expired", AccountID: accountID, TokenHash: "expired",
		CreatedAt: past.Add(-time.Hour), LastSeenAt: past, ExpiresAt: past,
	}); err != nil {
		t.Fatalf("seed expired session: %v", err)
	}

	ctx, seen := observeSessionsEnded()
	mint := func(tokenHash string) {
		t.Helper()
		if err := store.CreateSessionForVerifiedPassword(ctx, guardSession(accountID, tokenHash), "verified-hash", 1); err != nil {
			t.Fatalf("mint %s: %v", tokenHash, err)
		}
	}
	mint("first")
	requireSessionsEnded(t, *seen)
	mint("second")
	requireSessionsEnded(t, *seen, models.SessionsEnded{AccountID: accountID, Reason: models.SessionsEndedByCap, Sessions: 1})
}
