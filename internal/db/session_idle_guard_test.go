package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// seedIdleSession stores a session for accountID created at createdAt, last
// seen at lastSeenAt and expiring two days after now, so only the idle bound
// can end it inside a test.
func seedIdleSession(t *testing.T, store *Store, accountID, tokenHash string, createdAt, lastSeenAt time.Time) {
	t.Helper()
	if _, err := store.CreateSession(context.Background(), models.Session{
		ID:         tokenHash + "-id",
		AccountID:  accountID,
		TokenHash:  tokenHash,
		CreatedAt:  createdAt,
		LastSeenAt: lastSeenAt,
		ExpiresAt:  time.Now().UTC().Add(48 * time.Hour),
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}
}

func idleTestBlob(accountID string) models.EncryptedBlob {
	return models.EncryptedBlob{
		AccountID:      accountID,
		SchemaVersion:  1,
		Generation:     1,
		ChecksumSHA256: strings.Repeat("a", 64),
		Ciphertext:     []byte("ciphertext"),
		CiphertextSize: len("ciphertext"),
		UpdatedAt:      time.Now().UTC(),
	}
}

// Every in-transaction session guard ends a session unused for longer than
// the idle bound, well inside its absolute expiry: a sync write, a device
// attach, a step-up erase and a password change all refuse and change nothing.
func TestSessionGuardsRefuseASessionPastTheIdleBound(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	store.SetSessionIdleTTL(time.Hour)
	account := seedFaultInjectionAccount(t, store, "account-idle")
	now := time.Now().UTC()
	seedIdleSession(t, store, account.ID, "idle-session", now, now)

	restore := store.SetClockForTests(func() time.Time { return time.Now().Add(time.Hour + time.Minute) })
	if _, err := store.UpsertEncryptedBlob(ctx, "idle-session", noGenerationCeiling, idleTestBlob(account.ID)); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("write on an idle session: want ErrSessionRevoked, got %v", err)
	}
	if _, err := store.GetEncryptedBlob(ctx, account.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an idle session's write must store nothing, got %v", err)
	}
	if _, err := store.AttachDeviceForSession(ctx, bindingDevice(account.ID, "device-idle"), 5, "idle-session"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("device attach on an idle session: want ErrSessionRevoked, got %v", err)
	}
	if err := store.ChangeAccountPassword(ctx, account.ID, account.PasswordHash, "", "new-hash", "new-recovery", "idle-session"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("password change on an idle session: want ErrNotFound, got %v", err)
	}
	if err := store.DeleteAccountForSession(ctx, account.ID, account.PasswordHash, false, "idle-session"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("erase on an idle session: want ErrSessionRevoked, got %v", err)
	}
	stored, err := store.FindAccountByID(ctx, account.ID)
	if err != nil {
		t.Fatalf("an idle session's erase must leave the account, got %v", err)
	}
	if stored.PasswordHash != account.PasswordHash {
		t.Fatal("an idle session's password change must leave the hash")
	}
	restore()

	// Inside the bound the same session writes.
	restore = store.SetClockForTests(func() time.Time { return time.Now().Add(30 * time.Minute) })
	defer restore()
	if _, err := store.UpsertEncryptedBlob(ctx, "idle-session", noGenerationCeiling, idleTestBlob(account.ID)); err != nil {
		t.Fatalf("write on a session inside the idle bound: %v", err)
	}
}

// A zero idle bound is the documented off switch: only expires_at decides.
func TestSessionGuardsIgnoreIdlenessWhenTheBoundIsZero(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	store.SetSessionIdleTTL(0)
	account := seedFaultInjectionAccount(t, store, "account-idle-off")
	stale := time.Now().UTC().Add(-30 * 24 * time.Hour)
	seedIdleSession(t, store, account.ID, "stale-session", stale, stale)

	if _, err := store.UpsertEncryptedBlob(ctx, "stale-session", noGenerationCeiling, idleTestBlob(account.ID)); err != nil {
		t.Fatalf("write with the idle bound disabled: %v", err)
	}
	if store.SessionIdleTTL() != 0 {
		t.Fatalf("SessionIdleTTL = %s, want 0", store.SessionIdleTTL())
	}
	store.SetSessionIdleTTL(-time.Hour)
	if store.SessionIdleTTL() != 0 {
		t.Fatalf("a negative bound must read as disabled, got %s", store.SessionIdleTTL())
	}
}

// Touching slides the idle window, but a touch never revives a session that
// already went idle: it matches nothing and reports ErrNotFound, so a request
// racing past the in-process check still cannot reopen it.
func TestTouchSessionSlidesTheIdleWindowButNeverRevives(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	store.SetSessionIdleTTL(time.Hour)
	account := seedFaultInjectionAccount(t, store, "account-idle-touch")
	start := time.Now().UTC()
	seedIdleSession(t, store, account.ID, "touch-session", start, start)

	if err := store.TouchSession(ctx, "touch-session-id", start.Add(50*time.Minute)); err != nil {
		t.Fatalf("touch inside the bound: %v", err)
	}
	if err := store.TouchSession(ctx, "touch-session-id", start.Add(100*time.Minute)); err != nil {
		t.Fatalf("touch inside the slid bound: %v", err)
	}
	if err := store.TouchSession(ctx, "touch-session-id", start.Add(161*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("touch past the bound: want ErrNotFound, got %v", err)
	}
	session, err := store.FindSessionByTokenHash(ctx, "touch-session")
	if err != nil {
		t.Fatalf("find session: %v", err)
	}
	if !session.LastSeenAt.Equal(start.Add(100 * time.Minute)) {
		t.Fatalf("a refused touch must leave last_seen_at, got %s", session.LastSeenAt)
	}
}

// Past the session cap an idle session is evicted before a live one, even
// when the live one is older: an idle row authenticates nothing.
func TestSessionCapEvictsAnIdleSessionBeforeALiveOne(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	store.SetSessionIdleTTL(time.Hour)
	account := seedFaultInjectionAccount(t, store, "account-idle-cap")
	now := time.Now().UTC()
	seedIdleSession(t, store, account.ID, "live-older", now.Add(-4*time.Hour), now)
	seedIdleSession(t, store, account.ID, "idle-newer", now.Add(-3*time.Hour), now.Add(-2*time.Hour))

	if err := store.CreateSessionForVerifiedPassword(ctx, models.Session{
		ID:         "minted-id",
		AccountID:  account.ID,
		TokenHash:  "minted",
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(48 * time.Hour),
	}, account.PasswordHash, 2); err != nil {
		t.Fatalf("mint: %v", err)
	}
	if _, err := store.FindSessionByTokenHash(ctx, "idle-newer"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the idle session must be the one evicted, got %v", err)
	}
	for _, kept := range []string{"live-older", "minted"} {
		if _, err := store.FindSessionByTokenHash(ctx, kept); err != nil {
			t.Fatalf("session %s must survive the cap: %v", kept, err)
		}
	}
}

// A touch with an instant older than the stored last_seen_at (a racing
// request) leaves it in place: the idle window only moves forward.
func TestTouchSessionNeverMovesLastSeenBackwards(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	store.SetSessionIdleTTL(time.Hour)
	account := seedFaultInjectionAccount(t, store, "account-idle-touch-order")
	start := time.Now().UTC()
	seedIdleSession(t, store, account.ID, "order-session", start, start)

	if err := store.TouchSession(ctx, "order-session-id", start.Add(30*time.Minute)); err != nil {
		t.Fatalf("newer touch: %v", err)
	}
	if err := store.TouchSession(ctx, "order-session-id", start.Add(10*time.Minute)); err != nil {
		t.Fatalf("older touch on a live session: %v", err)
	}
	session, err := store.FindSessionByTokenHash(ctx, "order-session")
	if err != nil {
		t.Fatalf("find session: %v", err)
	}
	if !session.LastSeenAt.Equal(start.Add(30 * time.Minute)) {
		t.Fatalf("last_seen_at moved backwards to %s", session.LastSeenAt)
	}
}

// The expired-rows sweep also removes sessions idle past the bound, keeps a
// live one, and leaves idle rows alone when the bound is off.
func TestDeleteExpiredSessionsRemovesIdleSessions(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	account := seedFaultInjectionAccount(t, store, "account-idle-sweep")
	now := time.Now().UTC()
	seedIdleSession(t, store, account.ID, "sweep-idle", now.Add(-3*time.Hour), now.Add(-2*time.Hour))
	seedIdleSession(t, store, account.ID, "sweep-live", now.Add(-3*time.Hour), now.Add(-10*time.Minute))

	store.SetSessionIdleTTL(0)
	deleted, err := store.DeleteExpiredSessions(ctx, now, 0)
	if err != nil || deleted != 0 {
		t.Fatalf("bound off: deleted=%d err=%v, want 0", deleted, err)
	}

	store.SetSessionIdleTTL(time.Hour)
	deleted, err = store.DeleteExpiredSessions(ctx, now, 0)
	if err != nil || deleted != 1 {
		t.Fatalf("bound on: deleted=%d err=%v, want 1", deleted, err)
	}
	if _, err := store.FindSessionByTokenHash(ctx, "sweep-idle"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("idle session survived the sweep: %v", err)
	}
	if _, err := store.FindSessionByTokenHash(ctx, "sweep-live"); err != nil {
		t.Fatalf("live session swept: %v", err)
	}
}
