package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

func managedAccountErases() []accountErase {
	var managed []accountErase
	for _, tc := range accountErases {
		if tc.mode == "managed" {
			managed = append(managed, tc)
		}
	}
	return managed
}

func seedStampedManagedAccount(t *testing.T, store *Store, tc accountErase, accountID string, asOf time.Time) {
	t.Helper()
	ctx := context.Background()
	seedSessionRevokeAccount(t, store, accountID, "managed")
	if tc.lapsed {
		if err := store.SetAccountLapsed(ctx, accountID, time.Now().UTC().Add(-2*time.Hour)); err != nil {
			t.Fatalf("set account lapsed: %v", err)
		}
	}
	if err := store.DeleteManagedAccountSessions(ctx, accountID, &asOf); err != nil {
		t.Fatalf("stamped revoke: %v", err)
	}
}

func tombstoneStamp(t *testing.T, store *Store, accountID string) int64 {
	t.Helper()
	var stamp int64
	if err := store.db.QueryRowContext(context.Background(),
		`SELECT revoked_as_of FROM managed_revoke_tombstones WHERE account_id = ?`, accountID,
	).Scan(&stamp); err != nil {
		t.Fatalf("read tombstone: %v", err)
	}
	return stamp
}

// mint → revoke(T) → erase → a mint authorized at or before T issues no
// session; one authorized after T does. The kept tombstone holds the newer of
// the account's stamp and a tombstone for its id, whichever holds it.
func TestEraseKeepsOneTombstoneThatStillOrdersTheNextMint(t *testing.T) {
	for _, tc := range managedAccountErases() {
		for _, newer := range []string{"account stamp", "tombstone"} {
			t.Run(tc.name+"/"+newer+" newer", func(t *testing.T) {
				assertEraseKeepsNewestStamp(t, tc, newer == "tombstone")
			})
		}
	}
}

func assertEraseKeepsNewestStamp(t *testing.T, tc accountErase, tombstoneNewer bool) {
	t.Helper()
	store := openTestStore(t)
	ctx := context.Background()
	const accountID = "managed-erased-after-revoke"
	now := time.Now().UTC()
	revokedAt := now.Add(-time.Minute)
	accountStamp, tombstoneAt := revokedAt, revokedAt.Add(-time.Hour)
	if tombstoneNewer {
		accountStamp, tombstoneAt = tombstoneAt, revokedAt
	}

	seedStampedManagedAccount(t, store, tc, accountID, accountStamp)
	if _, err := store.db.ExecContext(ctx,
		`UPDATE managed_revoke_tombstones SET revoked_as_of = ? WHERE account_id = ?`,
		tombstoneAt.UnixNano(), accountID,
	); err != nil {
		t.Fatalf("set tombstone: %v", err)
	}
	seedRevokeTombstone(t, store, accountID+"-unrelated", now.UnixNano())

	if err := tc.erase(ctx, store, accountID); err != nil {
		t.Fatalf("erase: %v", err)
	}
	if rows := countAccountRows(t, store, "managed_revoke_tombstones", accountID); rows != 1 {
		t.Fatalf("tombstone rows after erase = %d, want 1", rows)
	}
	if got := tombstoneStamp(t, store, accountID); got != revokedAt.UnixNano() {
		t.Fatalf("tombstone stamp = %d, want the newest revoke %d", got, revokedAt.UnixNano())
	}

	if _, err := store.UpsertManagedAccount(ctx, models.Account{
		ID: accountID, Login: "managed:" + accountID, PasswordHash: "!", Mode: "managed", CreatedAt: now,
	}); err != nil {
		t.Fatalf("recreate managed account: %v", err)
	}
	mint := func(id string, authorizedAt time.Time) error {
		return store.CreateSessionForUnlapsedManagedAccount(ctx, models.Session{
			ID: id, AccountID: accountID, TokenHash: id + "-hash",
			CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
		}, 10, &authorizedAt)
	}
	if err := mint("stale", revokedAt); !errors.Is(err, ErrManagedAuthorizationRevoked) {
		t.Fatalf("mint authorized at the revoke: want ErrManagedAuthorizationRevoked, got %v", err)
	}
	if err := mint("fresh", revokedAt.Add(time.Nanosecond)); err != nil {
		t.Fatalf("mint authorized after the revoke: %v", err)
	}
}

// An erase with no stamped revoke to keep leaves no row: an unstamped managed
// account, and a self-hosted account even when a tombstone shares its id.
func TestEraseWithoutAStampKeepsNoTombstone(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if _, err := store.CreateAccount(ctx, models.Account{
		ID: "managed-never-revoked", Login: "managed:managed-never-revoked", PasswordHash: "!",
		Mode: "managed", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create managed account: %v", err)
	}
	if err := store.DeleteManagedAccount(ctx, "managed-never-revoked"); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if rows := countAccountRows(t, store, "managed_revoke_tombstones", "managed-never-revoked"); rows != 0 {
		t.Fatalf("unstamped managed erase: tombstone rows = %d, want 0", rows)
	}

	seedSessionRevokeAccount(t, store, "self-hosted-erased", "self_hosted") // seeds a tombstone for its id too
	if err := store.DeleteAccountForSession(ctx, "self-hosted-erased", "hash", false, "self-hosted-erased-token-hash-a"); err != nil {
		t.Fatalf("self-hosted erase: %v", err)
	}
	if rows := countAccountRows(t, store, "managed_revoke_tombstones", "self-hosted-erased"); rows != 0 {
		t.Fatalf("self-hosted erase: tombstone rows = %d, want 0", rows)
	}
}

// failInsertsOn makes every row insert on one table fail, through a second
// connection to the same database file.
func failInsertsOn(t *testing.T, dbPath string, table string) {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() {
		_ = raw.Close()
	}()
	if _, err := raw.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
		t.Fatalf("configure raw sqlite: %v", err)
	}
	if _, err := raw.Exec("CREATE TRIGGER fail_insert_" + table + " BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(ABORT, 'insert refused'); END"); err != nil { // #nosec G202 -- table is a test-fixture constant chosen by the test, never user input
		t.Fatalf("create insert-failing trigger on %s: %v", table, err)
	}
}

// An erase that cannot read the stamp, or cannot keep the tombstone, erases
// nothing: the account and its sessions stay.
func TestEraseThatCannotKeepTheTombstoneErasesNothing(t *testing.T) {
	faults := map[string]func(t *testing.T, dbPath string){
		"read stamp":     func(t *testing.T, dbPath string) { dropTable(t, dbPath, "managed_revoke_tombstones") },
		"keep tombstone": func(t *testing.T, dbPath string) { failInsertsOn(t, dbPath, "managed_revoke_tombstones") },
	}
	for _, tc := range managedAccountErases() {
		for name, fault := range faults {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				store, dbPath := newFileBackedTestStore(t)
				ctx := context.Background()
				const accountID = "managed-erase-fault"
				seedStampedManagedAccount(t, store, tc, accountID, time.Now().UTC().Add(-time.Minute))
				seedSessionRevokeAccountSession(t, store, accountID)
				fault(t, dbPath)

				if err := tc.erase(ctx, store, accountID); err == nil {
					t.Fatal("expected the erase to fail")
				}
				if _, err := store.FindAccountByID(ctx, accountID); err != nil {
					t.Fatalf("a failed erase must keep the account, got %v", err)
				}
				if _, err := store.FindSessionByTokenHash(ctx, accountID+"-after-revoke-hash"); err != nil {
					t.Fatalf("a failed erase must keep the session, got %v", err)
				}
			})
		}
	}
}

func seedSessionRevokeAccountSession(t *testing.T, store *Store, accountID string) {
	t.Helper()
	now := time.Now().UTC()
	if _, err := store.CreateSession(context.Background(), models.Session{
		ID: accountID + "-after-revoke", AccountID: accountID, TokenHash: accountID + "-after-revoke-hash",
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create session after revoke: %v", err)
	}
}
