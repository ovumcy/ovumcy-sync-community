package db

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// seedListedAccount creates an account with a signed device registry.
func seedListedAccount(t *testing.T, store *Store, accountID string) {
	t.Helper()
	createWindowTestAccount(t, store, accountID)
	if err := appendRegistry(t, store, accountID, "", registryEntries(0, 1)); err != nil {
		t.Fatalf("seed registry: %v", err)
	}
}

// seedDeviceRow stores a device last attached attachedAgo ago. A non-negative
// usedAgo also binds a session, last used that long ago, whose token hash is
// the device id prefixed with the account id.
func seedDeviceRow(t *testing.T, store *Store, accountID, deviceID string, attachedAgo, usedAgo time.Duration) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	device := bindingDevice(accountID, deviceID)
	device.LastSeenAt = now.Add(-attachedAgo)
	if usedAgo < 0 {
		if _, err := upsertDevice(ctx, store.db, device, 100); err != nil {
			t.Fatalf("seed device %s: %v", deviceID, err)
		}
		return
	}
	token := accountID + "/" + deviceID
	if _, err := store.CreateSession(ctx, models.Session{
		ID: token, AccountID: accountID, TokenHash: token,
		CreatedAt: now.Add(-attachedAgo), LastSeenAt: now.Add(-usedAgo), ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("seed session of %s: %v", deviceID, err)
	}
	if _, err := store.AttachDeviceForSession(ctx, device, 100, token); err != nil {
		t.Fatalf("attach %s: %v", deviceID, err)
	}
}

func deviceIDs(t *testing.T, store *Store, accountID string) []string {
	t.Helper()
	devices, err := store.ListDevicesForAccount(context.Background(), accountID)
	if err != nil {
		t.Fatalf("list devices: %v", err)
	}
	ids := make([]string, 0, len(devices))
	for _, device := range devices {
		ids = append(ids, device.DeviceID)
	}
	slices.Sort(ids)
	return ids
}

func requireDeviceIDs(t *testing.T, store *Store, accountID string, want ...string) {
	t.Helper()
	if got := deviceIDs(t, store, accountID); !slices.Equal(got, want) {
		t.Fatalf("devices of %s = %v, want %v", accountID, got, want)
	}
}

// TestAttachOnAFullListedAccountDropsTheRowUnusedForLongest: use is the later
// of the attach and the bound session's last request, so the longest-attached
// phone stays while it is in use. Only the dropped row's sessions end, and a
// second full account holding the same device ids keeps everything.
func TestAttachOnAFullListedAccountDropsTheRowUnusedForLongest(t *testing.T) {
	store := openTestStore(t)
	for _, accountID := range []string{"acct-a", "acct-b"} {
		seedListedAccount(t, store, accountID)
		seedDeviceRow(t, store, accountID, "device-in-use", 10*time.Hour, time.Minute)
		seedDeviceRow(t, store, accountID, "device-signed-out", time.Hour, -1)
		seedDeviceRow(t, store, accountID, "device-unused", 5*time.Hour, 5*time.Hour)
	}
	seedBindingSession(t, store, "acct-a", "a-unbound")
	seedBindingSession(t, store, "acct-a", "a-recovering")

	if err := attachForSession(store, "acct-a", "a-recovering", "device-new", 3); err != nil {
		t.Fatalf("attach on a full account: %v", err)
	}

	requireDeviceIDs(t, store, "acct-a", "device-in-use", "device-new", "device-signed-out")
	requireDeviceIDs(t, store, "acct-b", "device-in-use", "device-signed-out", "device-unused")
	for token, alive := range map[string]bool{
		"acct-a/device-unused": false,
		"acct-a/device-in-use": true,
		"a-unbound":            true,
		"a-recovering":         true,
		"acct-b/device-unused": true,
	} {
		if got := sessionExists(t, store, token); got != alive {
			t.Errorf("session %s alive=%v, want %v", token, got, alive)
		}
	}
}

// TestAttachOnAFullAccountWithoutARegistryIsRefused: another account's
// registry changes nothing for an account that has none.
func TestAttachOnAFullAccountWithoutARegistryIsRefused(t *testing.T) {
	store := openTestStore(t)
	seedListedAccount(t, store, "acct-listed")
	createWindowTestAccount(t, store, "acct-a")
	seedDeviceRow(t, store, "acct-a", "device-unused", 5*time.Hour, 5*time.Hour)
	seedBindingSession(t, store, "acct-a", "a-session")

	if err := attachForSession(store, "acct-a", "a-session", "device-new", 1); !errors.Is(err, ErrDeviceLimitReached) {
		t.Fatalf("expected ErrDeviceLimitReached, got %v", err)
	}
	requireDeviceIDs(t, store, "acct-a", "device-unused")
	if !sessionExists(t, store, "acct-a/device-unused") {
		t.Fatal("a refused attach must end no session")
	}
}

// TestListedAccountOverALoweredLimit: re-attaching a stored device drops
// nothing, and a new device brings the rows down to the limit.
func TestListedAccountOverALoweredLimit(t *testing.T) {
	store := openTestStore(t)
	seedListedAccount(t, store, "acct-a")
	for hours, deviceID := range []string{"device-0", "device-1", "device-2", "device-3"} {
		seedDeviceRow(t, store, "acct-a", deviceID, time.Duration(hours+1)*time.Hour, time.Duration(hours+1)*time.Hour)
	}

	if err := attachForSession(store, "acct-a", "acct-a/device-3", "device-3", 2); err != nil {
		t.Fatalf("re-attach over the limit: %v", err)
	}
	requireDeviceIDs(t, store, "acct-a", "device-0", "device-1", "device-2", "device-3")

	seedBindingSession(t, store, "acct-a", "a-session")
	if err := attachForSession(store, "acct-a", "a-session", "device-new", 2); err != nil {
		t.Fatalf("attach over the limit: %v", err)
	}
	// The re-attach made device-3 the most recently used of the four.
	requireDeviceIDs(t, store, "acct-a", "device-3", "device-new")
}

// TestConcurrentAttachesOnAListedAccountKeepTheLimit: every attach succeeds,
// the rows never pass the limit, and no bound session is left without a row.
func TestConcurrentAttachesOnAListedAccountKeepTheLimit(t *testing.T) {
	const limit, attaches = 3, 8
	store := openTestStore(t)
	seedListedAccount(t, store, "acct-a")
	for i := range attaches {
		seedBindingSession(t, store, "acct-a", fmt.Sprintf("session-%d", i))
	}

	errs := make([]error, attaches)
	var wg sync.WaitGroup
	for i := range attaches {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = attachForSession(store, "acct-a", fmt.Sprintf("session-%d", i), fmt.Sprintf("device-%d", i), limit)
		}()
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("attach %d: %v", i, err)
		}
	}
	if got := deviceCount(t, store, "acct-a"); got != limit {
		t.Errorf("device count=%d, want %d", got, limit)
	}
	var sessions, orphans int
	if err := store.db.QueryRow(`SELECT COUNT(1), COUNT(1) FILTER (WHERE NOT EXISTS (
		SELECT 1 FROM devices d WHERE d.account_id = s.account_id AND d.device_id = s.device_id))
		FROM sessions s WHERE account_id = 'acct-a'`).Scan(&sessions, &orphans); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if sessions != limit || orphans != 0 {
		t.Errorf("sessions=%d orphans=%d, want %d and 0", sessions, orphans, limit)
	}
}

// TestDroppingARowIsAllOrNothing: a failure at any step of the drop leaves the
// rows and the sessions as they were and attaches nothing.
func TestDroppingARowIsAllOrNothing(t *testing.T) {
	for name, breakStore := range map[string]func(t *testing.T, dbPath string){
		"registry read":  func(t *testing.T, dbPath string) { dropTable(t, dbPath, "device_registry_entries") },
		"session delete": func(t *testing.T, dbPath string) { failDeletesOn(t, dbPath, "sessions") },
		"device delete":  func(t *testing.T, dbPath string) { failDeletesOn(t, dbPath, "devices") },
	} {
		t.Run(name, func(t *testing.T) {
			store, dbPath := newFileBackedTestStore(t)
			seedListedAccount(t, store, "acct-a")
			seedDeviceRow(t, store, "acct-a", "device-unused", time.Hour, time.Hour)
			seedBindingSession(t, store, "acct-a", "a-session")
			breakStore(t, dbPath)

			err := attachForSession(store, "acct-a", "a-session", "device-new", 1)
			if err == nil || errors.Is(err, ErrDeviceLimitReached) {
				t.Fatalf("expected a store failure, got %v", err)
			}
			requireDeviceIDs(t, store, "acct-a", "device-unused")
			if !sessionExists(t, store, "acct-a/device-unused") {
				t.Fatal("the session must survive the rolled-back drop")
			}
		})
	}
}
