package db

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

const testOpaqueRecord = "opaque1$0011223344556677$1$AAAA"

func ticketID(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }

func storedServerKeys(t *testing.T, store *Store) []models.OpaqueServerKeys {
	t.Helper()
	var stored []models.OpaqueServerKeys
	if err := store.RewriteOpaqueServerKeys(context.Background(), func(rows []models.OpaqueServerKeys) ([]models.OpaqueServerKeys, error) {
		stored = rows
		return rows, nil
	}); err != nil {
		t.Fatalf("read server keys: %v", err)
	}
	return stored
}

func putServerKeys(t *testing.T, store *Store, next ...models.OpaqueServerKeys) error {
	t.Helper()
	return store.RewriteOpaqueServerKeys(context.Background(), func([]models.OpaqueServerKeys) ([]models.OpaqueServerKeys, error) {
		return next, nil
	})
}

func TestServerKeysAreRewrittenAsAWholeAndInOrder(t *testing.T) {
	store := openTestStore(t)
	// The ids are out of alphabetical order, so only seq can sort them.
	first := models.OpaqueServerKeys{Seq: 1, KeyID: "zz", Keys: "plain"}
	second := models.OpaqueServerKeys{Seq: 3, KeyID: "aa", Sealed: true, Keys: "sealed"}
	if err := putServerKeys(t, store, first, second); err != nil {
		t.Fatalf("store: %v", err)
	}
	if got := storedServerKeys(t, store); !slices.Equal(got, []models.OpaqueServerKeys{first, second}) {
		t.Fatalf("stored %+v", got)
	}

	refused := errors.New("cannot open")
	err := store.RewriteOpaqueServerKeys(context.Background(), func(rows []models.OpaqueServerKeys) ([]models.OpaqueServerKeys, error) {
		rows[0].Keys = "changed"
		return nil, refused
	})
	if !errors.Is(err, refused) {
		t.Fatalf("got %v, want the callback's own error", err)
	}
	// The second insert fails on the key id: the delete before it must not stay.
	if err := putServerKeys(t, store, second, models.OpaqueServerKeys{Seq: 4, KeyID: "aa", Keys: "third"}); err == nil {
		t.Fatal("two sets with one key id were stored")
	}
	if err := putServerKeys(t, store, second, models.OpaqueServerKeys{Seq: 3, KeyID: "bb", Keys: "third"}); err == nil {
		t.Fatal("two sets at one place were stored")
	}
	if got := storedServerKeys(t, store); !slices.Equal(got, []models.OpaqueServerKeys{first, second}) {
		t.Fatalf("a refused rewrite left %+v", got)
	}

	if err := putServerKeys(t, store, second); err != nil {
		t.Fatalf("drop the first: %v", err)
	}
	if got := storedServerKeys(t, store); !slices.Equal(got, []models.OpaqueServerKeys{second}) {
		t.Fatalf("stored %+v", got)
	}
}

// Every start reads the keys; only a change may write, or the row that a backup
// or another process is reading would be replaced for nothing.
func TestAnUnchangedKeyListWritesNothing(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	if err := putServerKeys(t, store, models.OpaqueServerKeys{Seq: 1, KeyID: "aa", Keys: "plain"}); err != nil {
		t.Fatalf("store: %v", err)
	}
	failDeletesOn(t, dbPath, "opaque_server_keys")
	if got := storedServerKeys(t, store); len(got) != 1 {
		t.Fatalf("stored %+v", got)
	}
	if err := putServerKeys(t, store); err == nil || !strings.Contains(err.Error(), "delete opaque server keys") {
		t.Fatalf("got %v, want the failed delete", err)
	}
}

func TestServerKeyFailuresSurface(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	dropTable(t, dbPath, "opaque_server_keys")
	if err := putServerKeys(t, store); err == nil || !strings.Contains(err.Error(), "list opaque server keys") {
		t.Fatalf("got %v, want the failed read", err)
	}
	_ = store.Close()
	if err := putServerKeys(t, store); err == nil || !strings.Contains(err.Error(), "begin opaque server keys") {
		t.Fatalf("got %v, want the failed begin", err)
	}
}

func TestRecordsWhoseKeySetIsGoneAreCounted(t *testing.T) {
	const stored, gone = "opaque1$aa$1$AAAA", "opaque1$aaa$1$AAAA"
	for name, tc := range map[string]struct {
		account, held string
		want          int
	}{
		"bcrypt only":              {"$2a$12$aaa$", "$2a$12$aaa$", 0},
		"both under a stored set":  {stored, stored, 0},
		"an account's set is gone": {gone, stored, 1},
		"a held reset's is gone":   {stored, gone, 1},
		"both are gone":            {gone, gone, 2},
		"a record that names none": {"opaque1$", stored, 1},
		"a record cut off in it":   {"opaque1$aa", stored, 1},
	} {
		t.Run(name, func(t *testing.T) {
			store := openTestStore(t)
			ctx := context.Background()
			now := time.Now().UTC()
			if err := putServerKeys(t, store, models.OpaqueServerKeys{Seq: 1, KeyID: "aa", Keys: "one"}); err != nil {
				t.Fatal(err)
			}
			account := seedHoldCandidate(t, store, "account-counted", "reset-token", now)
			if err := store.HoldPasswordReset(ctx, "reset-token", now, account.ID, "new-hash", "new-recovery", now.Add(48*time.Hour)); err != nil {
				t.Fatalf("hold: %v", err)
			}
			for statement, value := range map[string]string{
				`UPDATE accounts SET password_hash = ?`:                    tc.account,
				`UPDATE pending_password_resets SET new_password_hash = ?`: tc.held,
			} {
				if result, err := store.db.ExecContext(ctx, statement, value); err != nil {
					t.Fatal(err)
				} else if changed, err := result.RowsAffected(); err != nil || changed != 1 {
					t.Fatalf("%s: %d rows, %v; want 1", statement, changed, err)
				}
			}
			if got, err := store.CountOpaqueRecordsWithoutKeys(ctx); err != nil || got != tc.want {
				t.Fatalf("got %d, %v; want %d", got, err, tc.want)
			}
		})
	}

	store := openTestStore(t)
	_ = store.Close()
	if _, err := store.CountOpaqueRecordsWithoutKeys(context.Background()); err == nil || !strings.Contains(err.Error(), "count opaque records without keys") {
		t.Fatalf("got %v, want the failed read", err)
	}
}

func TestATicketWorksOnce(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	ctx := context.Background()
	expires := time.Now().Add(2 * time.Minute)

	if err := store.UseOpaqueTicket(ctx, ticketID(1), expires); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if err := store.UseOpaqueTicket(ctx, ticketID(1), expires.Add(time.Hour)); !errors.Is(err, ErrTicketUsed) {
		t.Fatalf("second use: got %v, want ErrTicketUsed", err)
	}
	if err := store.UseOpaqueTicket(ctx, ticketID(2), expires); err != nil {
		t.Fatalf("another ticket: %v", err)
	}
	for name, id := range map[string][]byte{"none": nil, "short": ticketID(3)[:15], "long": append(ticketID(3), 3)} {
		if err := store.UseOpaqueTicket(ctx, id, expires); err == nil || errors.Is(err, ErrTicketUsed) {
			t.Fatalf("%s id: got %v, want a refusal by the table", name, err)
		}
	}

	dropTable(t, dbPath, "opaque_used_tickets")
	if err := store.UseOpaqueTicket(ctx, ticketID(4), expires); err == nil || errors.Is(err, ErrTicketUsed) {
		t.Fatalf("without the table: got %v, want the failure itself", err)
	}
	if _, err := store.DeleteExpiredOpaqueTickets(ctx, expires, 0); err == nil {
		t.Fatal("a sweep without the table reported success")
	}
}

func TestOfManyMarksOfOneTicketOneSucceeds(t *testing.T) {
	store, _ := newFileBackedTestStore(t)
	expires := time.Now().Add(2 * time.Minute)
	results := make(chan error, 16)
	for range cap(results) {
		go func() { results <- store.UseOpaqueTicket(context.Background(), ticketID(1), expires) }()
	}
	first := 0
	for range cap(results) {
		switch err := <-results; {
		case err == nil:
			first++
		case !errors.Is(err, ErrTicketUsed):
			t.Errorf("got %v, want ErrTicketUsed", err)
		}
	}
	if first != 1 {
		t.Fatalf("%d marks succeeded", first)
	}
}

// A record can be stored only while its key set is.
func TestACredentialNeedsItsStoredKeySet(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	check := func(credential string) error {
		tx, err := store.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		defer func() { _ = tx.Rollback() }()
		return requireStoredKeySet(ctx, tx, credential)
	}
	// A point of the curve, x = 5, and 96 bytes that a record may hold as it likes.
	point := append([]byte{2, 32: 5}, make([]byte, 96)...)
	record := "opaque1$0011223344556677$1$" + base64.StdEncoding.EncodeToString(point)
	if err := check("$2a$12$bcrypt"); err != nil {
		t.Errorf("a bcrypt hash: %v", err)
	}
	if err := check(record); !errors.Is(err, ErrKeySetGone) {
		t.Errorf("no key set: got %v, want ErrKeySetGone", err)
	}
	account := seedFaultInjectionAccount(t, store, "account-record")
	session := seedLiveSession(t, store, account.ID)
	change := func() error {
		return store.ChangeAccountPassword(ctx, account.ID, account.PasswordHash, account.RecoveryCodeHash, record, "new-recovery", session)
	}
	if err := change(); !errors.Is(err, ErrKeySetGone) {
		t.Errorf("password change without the key set: got %v, want ErrKeySetGone", err)
	}
	if err := putServerKeys(t, store, models.OpaqueServerKeys{Seq: 1, KeyID: "0011223344556677", Keys: "keys"}); err != nil {
		t.Fatalf("store a key set: %v", err)
	}
	if err := check(record); err != nil {
		t.Errorf("with its key set: %v", err)
	}
	if err := change(); err != nil {
		t.Errorf("password change with the key set: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `DROP TABLE opaque_server_keys`); err != nil {
		t.Fatal(err)
	}
	if err := check(record); err == nil || errors.Is(err, ErrKeySetGone) {
		t.Errorf("without the table: got %v, want the failure itself", err)
	}
}

func TestAUsedTicketSaysNothingFinerThanAnHour(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	hour := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	for i, expires := range []time.Time{hour, hour.Add(time.Nanosecond), hour.Add(59*time.Minute + 59*time.Second)} {
		if err := store.UseOpaqueTicket(ctx, ticketID(byte(i)), expires.In(time.FixedZone("half past", 5*3600+1800))); err != nil {
			t.Fatalf("use: %v", err)
		}
		var stored int64
		if err := store.db.QueryRowContext(ctx, `SELECT expires_unix FROM opaque_used_tickets WHERE ticket_id = ?`, ticketID(byte(i))).Scan(&stored); err != nil {
			t.Fatalf("read: %v", err)
		}
		if stored != hour.Add(2*time.Hour).Unix() {
			t.Fatalf("expiry %s is stored as %s", expires, time.Unix(stored, 0).UTC())
		}
	}
	if _, err := store.db.ExecContext(ctx, `SELECT rowid FROM opaque_used_tickets`); err == nil {
		t.Fatal("the table has a rowid, which numbers the proofs in the order they came in")
	}
}

func TestSweepDropsOnlyTicketsPastTheirTime(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	hour := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	for i := range byte(3) {
		if err := store.UseOpaqueTicket(ctx, ticketID(i), hour); err != nil {
			t.Fatalf("use: %v", err)
		}
	}
	if err := store.UseOpaqueTicket(ctx, ticketID(9), hour.Add(time.Hour)); err != nil {
		t.Fatalf("use: %v", err)
	}

	for _, step := range []struct {
		cutoff time.Time
		limit  int
		want   int64
	}{
		{hour.Add(2*time.Hour - time.Second), 0, 0},
		{hour.Add(2 * time.Hour), 2, 2},
		{hour.Add(2 * time.Hour), 2, 1},
		{hour.Add(2 * time.Hour), 2, 0},
		{hour.Add(3 * time.Hour), 2, 1},
	} {
		if deleted, err := store.DeleteExpiredOpaqueTickets(ctx, step.cutoff, step.limit); err != nil || deleted != step.want {
			t.Fatalf("cutoff %s: deleted %d, %v; want %d", step.cutoff, deleted, err, step.want)
		}
	}
}

// A held reset carries an OPAQUE record like any hash: the record is applied as
// it was stored, and a record that changed in the meantime voids the hold.
func TestAHeldResetCarriesAnOpaqueRecord(t *testing.T) {
	const newRecord = testOpaqueRecord + "BBBB"
	for name, tc := range map[string]struct {
		changed string
		outcome PendingPasswordResetOutcome
		want    string
	}{
		"unchanged credential": {testOpaqueRecord, PendingPasswordResetApplied, newRecord},
		"changed credential":   {testOpaqueRecord + "CCCC", PendingPasswordResetVoided, testOpaqueRecord + "CCCC"},
	} {
		t.Run(name, func(t *testing.T) {
			store := openTestStore(t)
			ctx := context.Background()
			now := time.Now().UTC()
			account := seedHoldCandidate(t, store, "account-opaque", "reset-token", now)
			if err := store.UpdateAccountPasswordHash(ctx, account.ID, testOpaqueRecord); err != nil {
				t.Fatalf("store the record: %v", err)
			}
			if err := store.HoldPasswordReset(ctx, "reset-token", now, account.ID, newRecord, "new-recovery", now.Add(48*time.Hour)); err != nil {
				t.Fatalf("hold: %v", err)
			}
			if err := store.UpdateAccountPasswordHash(ctx, account.ID, tc.changed); err != nil {
				t.Fatalf("change: %v", err)
			}
			if outcome, err := store.ApplyDuePendingPasswordReset(ctx, account.ID, now.Add(49*time.Hour)); err != nil || outcome != tc.outcome {
				t.Fatalf("apply: %v, %v; want %v", outcome, err, tc.outcome)
			}
			stored, err := store.FindAccountByID(ctx, account.ID)
			if err != nil || stored.PasswordHash != tc.want {
				t.Fatalf("stored %q, %v; want %q", stored.PasswordHash, err, tc.want)
			}
		})
	}
}
