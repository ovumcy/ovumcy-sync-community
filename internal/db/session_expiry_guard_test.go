package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// A session that expires while its request is in flight writes nothing: the
// in-transaction guard reads expires_at against the store clock, not only
// the row's existence (SYNC-29 L11-4).
func TestSessionExpiringMidWriteIsRevoked(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	account := seedFaultInjectionAccount(t, store, "account-expiring")
	seedBindingSession(t, store, account.ID, "expiring-session")
	blob := models.EncryptedBlob{
		AccountID:      account.ID,
		SchemaVersion:  1,
		Generation:     5,
		ChecksumSHA256: strings.Repeat("a", 64),
		Ciphertext:     []byte("ciphertext"),
		CiphertextSize: len("ciphertext"),
		UpdatedAt:      time.Now().UTC(),
	}

	restore := store.SetClockForTests(func() time.Time { return time.Now().Add(time.Hour + time.Minute) })
	if _, err := store.UpsertEncryptedBlob(ctx, "expiring-session", noGenerationCeiling, blob); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("write on an expired session: want ErrSessionRevoked, got %v", err)
	}
	if _, err := store.GetEncryptedBlob(ctx, account.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an expired session's write must store nothing, got %v", err)
	}

	restore()
	if _, err := store.UpsertEncryptedBlob(ctx, "expiring-session", noGenerationCeiling, blob); err != nil {
		t.Fatalf("write on a live session: %v", err)
	}
}

// The step-up guard reads expires_at too: an erase whose session expired
// during the password compare erases nothing.
func TestStepUpWriteOnASessionExpiringMidRequestIsRevoked(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	account := seedFaultInjectionAccount(t, store, "account-expiring-stepup")
	seedBindingSession(t, store, account.ID, "expiring-stepup-session")

	restore := store.SetClockForTests(func() time.Time { return time.Now().Add(time.Hour + time.Minute) })
	if err := store.DeleteAccountForSession(ctx, account.ID, account.PasswordHash, false, "expiring-stepup-session"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("erase on an expired session: want ErrSessionRevoked, got %v", err)
	}
	if _, err := store.FindAccountByID(ctx, account.ID); err != nil {
		t.Fatalf("an expired session's erase must leave the account, got %v", err)
	}

	restore()
	if err := store.DeleteAccountForSession(ctx, account.ID, account.PasswordHash, false, "expiring-stepup-session"); err != nil {
		t.Fatalf("erase on a live session: %v", err)
	}
}
