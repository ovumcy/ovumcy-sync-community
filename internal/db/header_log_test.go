package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// headerRecordOf is a record of the right size that differs by content. The
// store never parses one.
func headerRecordOf(content string) []byte {
	sum := sha256.Sum256([]byte(content))
	return bytes.Repeat(sum[:], 7)[:206]
}

func insertHeaders(ctx context.Context, tx *sql.Tx, accountID string, from, count int64) error {
	for counter := from; counter < from+count; counter++ {
		if _, err := tx.ExecContext(ctx, `INSERT INTO backup_headers (account_id, counter, record) VALUES (?, ?, ?)`,
			accountID, counter, headerRecordOf(fmt.Sprint(counter))); err != nil {
			return err
		}
	}
	return nil
}

func seedHeaders(t *testing.T, store *Store, accountID string, from, count int64) {
	t.Helper()
	if err := inTx(t, store, func(ctx context.Context, tx *sql.Tx) error {
		return insertHeaders(ctx, tx, accountID, from, count)
	}); err != nil {
		t.Fatalf("seed headers: %v", err)
	}
}

func storedCounters(t *testing.T, store *Store, accountID string) []int64 {
	t.Helper()
	rows, err := store.db.Query(`SELECT counter FROM backup_headers WHERE account_id = ? ORDER BY counter`, accountID)
	if err != nil {
		t.Fatalf("list counters: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var counters []int64
	for rows.Next() {
		var counter int64
		if err := rows.Scan(&counter); err != nil {
			t.Fatalf("scan counter: %v", err)
		}
		counters = append(counters, counter)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("counters: %v", err)
	}
	return counters
}

// listedBlobWriters are the two ways a backup is stored under a registry. Both
// follow the state seedFullState stores.
var listedBlobWriters = map[string]func(store *Store, blob models.EncryptedBlob) error{
	"upload": func(store *Store, blob models.EncryptedBlob) error {
		_, err := store.UpsertEncryptedBlobAtRegistry(context.Background(), "caller", registryHash(0), noGenerationCeiling,
			blob, nil, rekeyBlob(10, "stored").ChecksumSHA256)
		return err
	},
	"state write": func(store *Store, blob models.EncryptedBlob) error {
		write := stateWriteOf(false)
		write.Blob = &blob
		return store.WriteState(context.Background(), write, liveCaller)
	},
}

func TestABackupIsStoredWithItsHeader(t *testing.T) {
	for name, write := range listedBlobWriters {
		t.Run(name, func(t *testing.T) {
			store := seedFullState(t)
			blob := rekeyBlob(11, "next")
			if err := write(store, blob); err != nil {
				t.Fatalf("write: %v", err)
			}
			page, err := store.ListBackupHeaders(context.Background(), stateAccount, 0, 10)
			if err != nil || page.NewestCounter == nil || *page.NewestCounter != 11 || len(page.Records) != 2 {
				t.Fatalf("log = %#v, %v", page, err)
			}
			if !bytes.Equal(page.Records[0], headerRecordOf("10")) || !bytes.Equal(page.Records[1], blob.HeaderRecord) {
				t.Fatal("the log holds other records")
			}

			before := dumpState(t, store)
			if err := write(store, blob); !errors.Is(err, ErrStaleGeneration) && !errors.Is(err, ErrRegistryConflict) {
				t.Fatalf("the same write again: %v", err)
			}
			if after := dumpState(t, store); after != before {
				t.Fatal("a repeated write changed the state")
			}
		})
	}
}

// Whatever fails between the backup and its header, both are stored or neither.
func TestABackupAndItsHeaderAreStoredTogetherOrNotAtAll(t *testing.T) {
	for name, write := range listedBlobWriters {
		for _, tc := range []struct {
			name    string
			trigger string
			record  []byte
		}{
			{"later records are not dropped", `BEFORE DELETE ON backup_headers WHEN OLD.counter = 6000`, headerRecordOf("next")},
			{"the header is not stored", `BEFORE INSERT ON backup_headers`, headerRecordOf("next")},
			{"the fault comes after the header", `AFTER INSERT ON backup_headers`, headerRecordOf("next")},
			{"old records are not trimmed", `BEFORE DELETE ON backup_headers WHEN OLD.counter = 100`, headerRecordOf("next")},
			{"no header", "", nil},
			{"a header one byte short", "", headerRecordOf("next")[:205]},
		} {
			t.Run(name+", "+tc.name, func(t *testing.T) {
				store := seedFullState(t)
				seedHeaders(t, store, stateAccount, 100, maxBackupHeaders)
				seedHeaders(t, store, stateAccount, 6000, 1)
				if tc.trigger != "" {
					if _, err := store.db.Exec(`CREATE TRIGGER fault ` + tc.trigger + ` BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil { // #nosec G202 -- fixed trigger texts
						t.Fatalf("install fault: %v", err)
					}
				}
				before := dumpState(t, store)
				blob := rekeyBlob(5000, "next")
				blob.HeaderRecord = tc.record
				err := write(store, blob)
				if err == nil || tc.trigger != "" && !strings.Contains(err.Error(), "injected") {
					t.Fatalf("got %v, want the fault", err)
				}
				if after := dumpState(t, store); after != before {
					t.Fatal("a failed write changed the state")
				}
			})
		}
	}
}

// The log ends with the stored backup and holds the newest records only. Other
// accounts keep theirs.
func TestTheHeaderLogKeepsTheNewestRecords(t *testing.T) {
	for name, write := range listedBlobWriters {
		t.Run(name, func(t *testing.T) {
			store := seedFullState(t)
			seedHeaders(t, store, stateAccount, 100, maxBackupHeaders)
			seedHeaders(t, store, stateAccount, 6000, 2)
			seedFaultInjectionAccount(t, store, "other")
			seedHeaders(t, store, "other", 1, 3)

			if err := write(store, rekeyBlob(5000, "next")); err != nil {
				t.Fatalf("write: %v", err)
			}
			counters := storedCounters(t, store, stateAccount)
			if len(counters) != maxBackupHeaders || counters[0] != 101 || counters[len(counters)-1] != 5000 {
				t.Fatalf("%d records from %d to %d", len(counters), counters[0], counters[len(counters)-1])
			}
			if other := storedCounters(t, store, "other"); !slices.Equal(other, []int64{1, 2, 3}) {
				t.Fatalf("another account's log = %v", other)
			}
		})
	}
}

func TestAStartOverBeginsANewHeaderLog(t *testing.T) {
	store := seedFullState(t)
	if err := store.WriteState(context.Background(), stateWriteOf(true), liveCaller); err != nil {
		t.Fatalf("start over: %v", err)
	}
	if counters := storedCounters(t, store, stateAccount); !slices.Equal(counters, []int64{1}) {
		t.Fatalf("log = %v", counters)
	}
}

func TestProtocolOneWritersAddNoHeader(t *testing.T) {
	store := rekeyTestStore(t)
	if _, err := store.UpsertEncryptedBlob(context.Background(), "caller", noGenerationCeiling, rekeyBlob(1, "v1")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if counters := storedCounters(t, store, stateAccount); len(counters) != 0 {
		t.Fatalf("log = %v", counters)
	}
}

func TestHeaderLogReadsArePaged(t *testing.T) {
	store := rekeyTestStore(t)
	seedFaultInjectionAccount(t, store, "other")
	seedHeaders(t, store, stateAccount, 5, 4)
	for _, tc := range []struct {
		account  string
		from     int64
		limit    int
		newest   int64
		counters []int64
	}{
		{stateAccount, 0, 10, 8, []int64{5, 6, 7, 8}},
		{stateAccount, 0, 2, 8, []int64{5, 6}},
		{stateAccount, 7, 2, 8, []int64{7, 8}},
		{stateAccount, 8, 2, 8, []int64{8}},
		{stateAccount, 9, 2, 8, nil},
		{"other", 0, 2, 0, nil},
	} {
		page, err := store.ListBackupHeaders(context.Background(), tc.account, tc.from, tc.limit)
		if err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		if (page.NewestCounter == nil) != (tc.newest == 0) || page.NewestCounter != nil && *page.NewestCounter != tc.newest {
			t.Fatalf("%+v: newest = %v", tc, page.NewestCounter)
		}
		want := make([][]byte, 0, len(tc.counters))
		for _, counter := range tc.counters {
			want = append(want, headerRecordOf(fmt.Sprint(counter)))
		}
		if !slices.EqualFunc(page.Records, want, bytes.Equal) {
			t.Fatalf("%+v: %d other records", tc, len(page.Records))
		}
	}
}

// A database at 0021 whose account has a registry and a backup keeps both. Its
// log starts with the next backup.
func TestMigration0022KeepsAPopulatedPreviousSchema(t *testing.T) {
	ctx := context.Background()
	store := openStoreBefore(t, "0022")
	seedFaultInjectionAccount(t, store, stateAccount)
	seedChangePasswordSession(t, store, stateAccount, "caller")
	if err := inTx(t, store, func(ctx context.Context, tx *sql.Tx) error {
		if err := appendRegistryEntries(ctx, tx, stateAccount, "", registryEntries(0, 1)); err != nil {
			return err
		}
		return writeEncryptedBlob(ctx, tx, noGenerationCeiling, rekeyBlob(10, "stored"), nil)
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	if err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if blob, err := store.GetEncryptedBlob(ctx, stateAccount); err != nil || blob.Generation != 10 || string(blob.Ciphertext) != "stored" {
		t.Fatalf("blob after the upgrade = %#v, %v", blob, err)
	}
	if page := mustListRegistry(t, store, stateAccount, 0, 1<<20); len(page.Entries) != 1 {
		t.Fatalf("registry after the upgrade = %#v", page)
	}
	if counters := storedCounters(t, store, stateAccount); len(counters) != 0 {
		t.Fatalf("log after the upgrade = %v", counters)
	}
	if err := listedBlobWriters["upload"](store, rekeyBlob(11, "next")); err != nil {
		t.Fatalf("first backup after the upgrade: %v", err)
	}
	if counters := storedCounters(t, store, stateAccount); !slices.Equal(counters, []int64{11}) {
		t.Fatalf("log = %v", counters)
	}
}

// A rowid would keep the order in which the accounts made their backups.
func TestTheHeaderLogHasNoRowID(t *testing.T) {
	if _, err := openTestStore(t).db.Exec(`SELECT rowid FROM backup_headers`); err == nil {
		t.Fatal("backup_headers has a rowid")
	}
}
