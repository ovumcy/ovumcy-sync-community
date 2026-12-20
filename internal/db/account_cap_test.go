package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

func capAccount(id, mode string) (models.Account, models.Session) {
	now := time.Now().UTC()
	account := models.Account{
		ID:           id,
		Login:        id + "@example.com",
		PasswordHash: "hash",
		Mode:         mode,
		CreatedAt:    now,
	}
	session := models.Session{
		ID:         id + "-session",
		AccountID:  id,
		TokenHash:  id + "-token",
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(time.Hour),
	}
	return account, session
}

func countAccounts(t *testing.T, store *Store) int {
	t.Helper()
	var count int
	if err := store.db.QueryRowContext(context.Background(), `SELECT COUNT(1) FROM accounts`).Scan(&count); err != nil {
		t.Fatalf("count accounts: %v", err)
	}
	return count
}

// At the cap the insert stores neither the account nor its session; a
// managed account is not counted, and a non-positive cap means no ceiling.
func TestCreateAccountWithSessionCappedStopsAtTheCap(t *testing.T) {
	store, _ := newFileBackedTestStore(t)
	ctx := context.Background()

	managed, managedSession := capAccount("managed-one", "managed")
	if err := store.CreateAccountWithSessionCapped(ctx, managed, managedSession, 2); err != nil {
		t.Fatalf("a managed account under the cap: %v", err)
	}
	for _, id := range []string{"self-one", "self-two"} {
		account, session := capAccount(id, "self_hosted")
		if err := store.CreateAccountWithSessionCapped(ctx, account, session, 2); err != nil {
			t.Fatalf("%s under the cap: %v", id, err)
		}
	}

	refused, refusedSession := capAccount("self-three", "self_hosted")
	if err := store.CreateAccountWithSessionCapped(ctx, refused, refusedSession, 2); !errors.Is(err, ErrAccountLimit) {
		t.Fatalf("at the cap: err = %v, want ErrAccountLimit", err)
	}
	if got := countAccounts(t, store); got != 3 {
		t.Fatalf("a refused registration stored a row: %d accounts, want 3", got)
	}
	var sessions int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM sessions WHERE account_id = ?`, "self-three").Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("a refused registration stored a session: %d, %v", sessions, err)
	}

	// Zero means no ceiling.
	if err := store.CreateAccountWithSessionCapped(ctx, refused, refusedSession, 0); err != nil {
		t.Fatalf("an uncapped insert: %v", err)
	}
}

// A taken login under the cap is still a conflict, not a limit refusal.
func TestCreateAccountWithSessionCappedKeepsTheLoginConflict(t *testing.T) {
	store, _ := newFileBackedTestStore(t)
	ctx := context.Background()

	first, firstSession := capAccount("dup", "self_hosted")
	if err := store.CreateAccountWithSessionCapped(ctx, first, firstSession, 5); err != nil {
		t.Fatalf("first: %v", err)
	}
	again, againSession := capAccount("dup-again", "self_hosted")
	again.Login = first.Login
	if err := store.CreateAccountWithSessionCapped(ctx, again, againSession, 5); !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v, want ErrConflict", err)
	}
}

// Racing registrations never overshoot the cap: the count and the insert are
// one statement.
func TestConcurrentCreateAccountNeverExceedsMaxAccounts(t *testing.T) {
	const maxAccounts = 3
	store, _ := newFileBackedTestStore(t)

	const fanout = 10
	results := make([]error, fanout)
	start := make(chan struct{})
	var wg gosync.WaitGroup
	for i := range fanout {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			account, session := capAccount(fmt.Sprintf("racer-%02d", i), "self_hosted")
			<-start
			results[i] = store.CreateAccountWithSessionCapped(context.Background(), account, session, maxAccounts)
		}(i)
	}
	close(start)
	wg.Wait()

	created := 0
	for i, err := range results {
		switch {
		case err == nil:
			created++
		case !errors.Is(err, ErrAccountLimit):
			t.Fatalf("racer %d: %v", i, err)
		}
	}
	if created != maxAccounts || countAccounts(t, store) != maxAccounts {
		t.Fatalf("created %d, stored %d, want exactly %d", created, countAccounts(t, store), maxAccounts)
	}
}

// A store fault under the cap surfaces as a wrapped insert error: neither a
// conflict nor a limit refusal.
func TestCreateAccountWithSessionCappedSurfacesAnInsertFault(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	dropTable(t, dbPath, "accounts")

	account, session := capAccount("self-fault", "self_hosted")
	err := store.CreateAccountWithSessionCapped(context.Background(), account, session, 2)
	if err == nil {
		t.Fatal("an insert into a missing accounts table succeeded")
	}
	if errors.Is(err, ErrConflict) || errors.Is(err, ErrAccountLimit) {
		t.Fatalf("a store fault was reported as a domain refusal: %v", err)
	}
	if !strings.Contains(err.Error(), "insert account") {
		t.Fatalf("err = %v, want the insert account wrapper", err)
	}
}
