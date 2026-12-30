package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

const stateAccount = "account-target"

var stateTables = []string{
	"device_registry_entries", "epoch_key_deliveries", "recovery_packages_v2", "encrypted_blobs", "recovery_key_packages",
	"backup_headers",
}

// dumpState renders every state row the store holds, for a byte comparison.
func dumpState(t *testing.T, store *Store) string {
	t.Helper()
	var dump strings.Builder
	for _, table := range stateTables {
		rows, err := store.db.Query(`SELECT * FROM ` + table + ` ORDER BY 1, 2`) // #nosec G202 -- fixed table names
		if err != nil {
			t.Fatalf("dump %s: %v", table, err)
		}
		columns, err := rows.Columns()
		if err != nil {
			t.Fatalf("columns of %s: %v", table, err)
		}
		for rows.Next() {
			values := make([]any, len(columns))
			targets := make([]any, len(columns))
			for i := range values {
				targets[i] = &values[i]
			}
			if err := rows.Scan(targets...); err != nil {
				t.Fatalf("scan %s: %v", table, err)
			}
			fmt.Fprintf(&dump, "%s %q\n", table, values)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("rows of %s: %v", table, err)
		}
		_ = rows.Close()
	}
	return dump.String()
}

func countStateRows(t *testing.T, store *Store, table string) int {
	t.Helper()
	var count int
	if err := store.db.QueryRow(`SELECT COUNT(1) FROM ` + table).Scan(&count); err != nil { // #nosec G202 -- fixed table names
		t.Fatalf("count %s: %v", table, err)
	}
	return count
}

// seedFullState gives the account a row in every state table: a registry of
// two entries with a delivery and a package, a blob at generation 10, and the
// protocol 1 package that only a start-over is to clear.
func seedFullState(t *testing.T) *Store {
	t.Helper()
	store := rekeyTestStore(t)
	ctx := context.Background()
	if _, err := store.UpsertRecoveryKeyPackage(ctx, stepUpTestPackage(stateAccount)); err != nil {
		t.Fatalf("seed v1 package: %v", err)
	}
	if _, err := store.UpsertEncryptedBlob(ctx, "caller", noGenerationCeiling, rekeyBlob(10, "stored")); err != nil {
		t.Fatalf("seed blob: %v", err)
	}
	seedRegistryState(t, store, stateAccount)
	return store
}

// stateWriteOf is a write of every kind of object for the state seedFullState
// stores.
func stateWriteOf(startOver bool) StateWrite {
	write := StateWrite{
		AccountID:               stateAccount,
		StartOver:               startOver,
		ExpectedRegistryHashHex: registryHash(0),
		ExpectedGeneration:      10,
		ExpectedChecksumHex:     rekeyBlob(10, "stored").ChecksumSHA256,
		Entries:                 registryEntries(1, 2),
		Epoch:                   2,
		Deliveries:              []models.EpochDelivery{registryDelivery("device-a", 2), registryDelivery("device-b", 2)},
		RecoveryPackage:         &models.RecoveryPackageV2{RecoveryKeyID: strings.Repeat("f", 32), Epoch: 2, Body: []byte("new package"), SigHex: "sig"},
		GenerationCeiling:       noGenerationCeiling,
	}
	blob := rekeyBlob(11, "replacement")
	if startOver {
		write.Entries = registryEntries(0, 1)
		write.Epoch = 1
		blob.Generation = 1
	}
	write.Blob = &blob
	return write
}

var liveCaller = StateGuard{SessionTokenHash: "caller"}

func TestWriteStateStoresEveryPart(t *testing.T) {
	for _, startOver := range []bool{false, true} {
		t.Run(fmt.Sprintf("start over %v", startOver), func(t *testing.T) {
			store := seedFullState(t)
			write := stateWriteOf(startOver)
			if err := store.WriteState(context.Background(), write, liveCaller); err != nil {
				t.Fatalf("write state: %v", err)
			}
			head, err := store.ReadStateHead(context.Background(), stateAccount)
			if err != nil {
				t.Fatalf("read head: %v", err)
			}
			newest := write.Entries[len(write.Entries)-1]
			if head.RegistryHashHex != newest.EntryHashHex || head.BlobGeneration != write.Blob.Generation {
				t.Fatalf("unexpected head %#v", head)
			}
			if head.HasRecoveryPackageV1 == startOver {
				t.Fatalf("protocol 1 package kept = %v", head.HasRecoveryPackageV1)
			}
			wantEntries := 3
			if startOver {
				wantEntries = 1
			}
			if got := countStateRows(t, store, "device_registry_entries"); got != wantEntries {
				t.Fatalf("%d entries stored, want %d", got, wantEntries)
			}
			if got := countStateRows(t, store, "epoch_key_deliveries"); got != 2 {
				t.Fatalf("%d deliveries stored", got)
			}
			stored, err := store.GetRecoveryPackageV2(context.Background(), stateAccount)
			if err != nil || string(stored.Body) != "new package" {
				t.Fatalf("recovery package %q, %v", stored.Body, err)
			}
		})
	}
}

// A failure of any single statement leaves the old state byte for byte.
func TestAFaultAtAnyStepOfAStateWriteChangesNothing(t *testing.T) {
	type step struct {
		startOver bool
		event     string
		table     string
		// when narrows the trigger to one row.
		when string
	}
	steps := []step{
		{false, "INSERT", "device_registry_entries", "NEW.seq = 1"},
		{false, "INSERT", "device_registry_entries", "NEW.seq = 2"},
		{false, "DELETE", "epoch_key_deliveries", "1"},
		{false, "INSERT", "epoch_key_deliveries", "NEW.recipient_id = 'device-b'"},
		{false, "UPDATE", "recovery_packages_v2", "1"},
		{false, "UPDATE", "encrypted_blobs", "1"},
		{false, "INSERT", "backup_headers", "1"},
	}
	for _, table := range stateTables {
		steps = append(steps, step{true, "DELETE", table, "1"})
		if table != "recovery_key_packages" {
			steps = append(steps, step{true, "INSERT", table, "1"})
		}
	}
	for _, tc := range steps {
		t.Run(fmt.Sprintf("start over %v %s %s %s", tc.startOver, tc.event, tc.table, tc.when), func(t *testing.T) {
			store := seedFullState(t)
			before := dumpState(t, store)
			trigger := fmt.Sprintf(`CREATE TRIGGER fault BEFORE %s ON %s WHEN %s BEGIN SELECT RAISE(ABORT, 'injected'); END`, tc.event, tc.table, tc.when)
			if _, err := store.db.Exec(trigger); err != nil {
				t.Fatalf("install fault: %v", err)
			}
			err := store.WriteState(context.Background(), stateWriteOf(tc.startOver), liveCaller)
			if err == nil || !strings.Contains(err.Error(), "injected") {
				t.Fatalf("expected the injected fault, got %v", err)
			}
			if after := dumpState(t, store); after != before {
				t.Fatalf("state changed\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

func TestWriteStateRefusalsChangeNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(write *StateWrite)
		guard StateGuard
		want  error
	}{
		{"another newest entry", func(w *StateWrite) { w.ExpectedRegistryHashHex = registryHash(5) }, liveCaller, ErrRegistryConflict},
		{"no entry expected", func(w *StateWrite) { w.ExpectedRegistryHashHex = "" }, liveCaller, ErrRegistryConflict},
		{"another generation", func(w *StateWrite) { w.ExpectedGeneration = 9 }, liveCaller, ErrStaleGeneration},
		{"no blob expected", func(w *StateWrite) { w.ExpectedGeneration = 0 }, liveCaller, ErrStaleGeneration},
		{"another backup under the same generation", func(w *StateWrite) { w.ExpectedChecksumHex = rekeyBlob(10, "another").ChecksumSHA256 }, liveCaller, ErrStaleGeneration},
		{"no backup named", func(w *StateWrite) { w.ExpectedChecksumHex = "" }, liveCaller, ErrStaleGeneration},
		{"a session that ended", func(*StateWrite) {}, StateGuard{SessionTokenHash: "gone"}, ErrSessionRevoked},
		{"a password changed meanwhile", func(*StateWrite) {}, StateGuard{SessionTokenHash: "caller", StepUp: true, VerifiedHash: "old"}, ErrConflict},
		{"a second factor enrolled meanwhile", func(*StateWrite) {}, StateGuard{SessionTokenHash: "caller", StepUp: true, VerifiedHash: "hash", VerifiedTOTPEnabled: true}, ErrTOTPStateChanged},
	} {
		for _, startOver := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, start over %v", tc.name, startOver), func(t *testing.T) {
				store := seedFullState(t)
				before := dumpState(t, store)
				write := stateWriteOf(startOver)
				tc.edit(&write)
				if err := store.WriteState(context.Background(), write, tc.guard); !errors.Is(err, tc.want) {
					t.Fatalf("got %v, want %v", err, tc.want)
				}
				if after := dumpState(t, store); after != before {
					t.Fatal("a refused write changed the state")
				}
			})
		}
	}
}

// Of writes made for one head, whatever their kind, exactly one lands.
func TestConcurrentStateWritesCommitOnce(t *testing.T) {
	store := seedFullState(t)
	const writers = 6
	errs := make([]error, writers)
	var group sync.WaitGroup
	for i := range writers {
		group.Go(func() {
			errs[i] = store.WriteState(context.Background(), stateWriteOf(i%2 == 0), liveCaller)
		})
	}
	group.Wait()
	won := 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, ErrRegistryConflict) && !errors.Is(err, ErrStaleGeneration):
			t.Fatalf("a losing write got %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d writes committed", won)
	}
}

// A first entry never lands beside what protocol 1 stored.
func TestAFirstEntryOverProtocolOneStateNeedsAStartOver(t *testing.T) {
	ctx := context.Background()
	for name, seed := range map[string]func(store *Store) error{
		"blob": func(store *Store) error {
			_, err := store.UpsertEncryptedBlob(ctx, "caller", noGenerationCeiling, rekeyBlob(10, "v1"))
			return err
		},
		"package": func(store *Store) error {
			_, err := store.UpsertRecoveryKeyPackage(ctx, stepUpTestPackage(stateAccount))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := rekeyTestStore(t)
			if err := seed(store); err != nil {
				t.Fatalf("seed: %v", err)
			}
			head, err := store.ReadStateHead(ctx, stateAccount)
			if err != nil {
				t.Fatalf("head: %v", err)
			}
			write := stateWriteOf(true)
			write.ExpectedRegistryHashHex = ""
			write.ExpectedGeneration = head.BlobGeneration
			write.ExpectedChecksumHex = head.BlobChecksumHex
			write.StartOver = false
			if err := store.WriteState(ctx, write, liveCaller); !errors.Is(err, ErrStartOverRequired) {
				t.Fatalf("append got %v", err)
			}
			write.StartOver = true
			if err := store.WriteState(ctx, write, liveCaller); err != nil {
				t.Fatalf("start over: %v", err)
			}
			if countStateRows(t, store, "recovery_key_packages") != 0 || countStateRows(t, store, "encrypted_blobs") != 1 {
				t.Fatal("protocol 1 state survived the start-over")
			}
		})
	}
}

// A start-over removes the protocol 1 package and keeps the sessions, whose
// expected fingerprint was read from it. None of them can put another one.
func TestAStartOverLeavesNoRoomForAPackage(t *testing.T) {
	ctx := context.Background()
	store := seedFullState(t)
	seedChangePasswordSession(t, store, stateAccount, "other")
	if err := store.WriteState(ctx, stateWriteOf(true), liveCaller); err != nil {
		t.Fatalf("start over: %v", err)
	}
	for _, session := range []string{"caller", "other"} {
		if _, err := store.InsertRecoveryKeyPackageForSession(ctx, stepUpTestPackage(stateAccount), session); !errors.Is(err, ErrRegistryExists) {
			t.Fatalf("%s: got %v, want ErrRegistryExists", session, err)
		}
	}
}

// The protocol 1 writers refuse an account with a registry inside their own
// transaction, after the caller's checks passed.
func TestProtocolOneWritersRefuseAnAccountWithARegistry(t *testing.T) {
	ctx := context.Background()
	k1 := stepUpTestPackage(stateAccount)
	for name, tc := range map[string]struct {
		write func(store *Store) error
		want  error
	}{
		"recovery key overwrite": {func(store *Store) error {
			_, err := store.UpsertRecoveryKeyPackageForSession(ctx, k1, "hash", false, "caller")
			return err
		}, ErrRegistryExists},
		"first recovery key": {func(store *Store) error {
			_, err := store.InsertRecoveryKeyPackageForSession(ctx, k1, "caller")
			return err
		}, ErrRegistryExists},
		"re-key": {func(store *Store) error {
			guard := RekeyGuard{Mode: RekeyStepUp, SessionTokenHash: "caller", VerifiedHash: "hash"}
			_, err := store.ReplaceRecoveryKeyAndBlobForSession(ctx, k1, rekeyBlob(11, "v1"), guard, noGenerationCeiling, 10)
			return err
		}, ErrRegistryExists},
		"blob judged without a registry": {func(store *Store) error {
			_, err := store.UpsertEncryptedBlob(ctx, "caller", noGenerationCeiling, rekeyBlob(11, "v1"))
			return err
		}, ErrRegistryConflict},
		"blob judged against an older entry": {func(store *Store) error {
			_, err := store.UpsertEncryptedBlobAtRegistry(ctx, "caller", registryHash(7), noGenerationCeiling, rekeyBlob(11, "v5"), nil, rekeyBlob(10, "stored").ChecksumSHA256)
			return err
		}, ErrRegistryConflict},
		"blob that names another backup": {func(store *Store) error {
			_, err := store.UpsertEncryptedBlobAtRegistry(ctx, "caller", registryHash(0), noGenerationCeiling, rekeyBlob(11, "v5"), nil, rekeyBlob(10, "another").ChecksumSHA256)
			return err
		}, ErrStaleGeneration},
		"blob that names no backup": {func(store *Store) error {
			_, err := store.UpsertEncryptedBlobAtRegistry(ctx, "caller", registryHash(0), noGenerationCeiling, rekeyBlob(11, "v5"), nil, "")
			return err
		}, ErrStaleGeneration},
	} {
		t.Run(name, func(t *testing.T) {
			store := seedFullState(t)
			before := dumpState(t, store)
			if err := tc.write(store); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if after := dumpState(t, store); after != before {
				t.Fatal("a refused write changed the state")
			}
		})
	}

	store := seedFullState(t)
	if _, err := store.UpsertEncryptedBlobAtRegistry(ctx, "caller", registryHash(0), noGenerationCeiling, rekeyBlob(11, "v5"), nil, rekeyBlob(10, "stored").ChecksumSHA256); err != nil {
		t.Fatalf("a blob judged against the newest entry: %v", err)
	}
}

// A join that brings no blob replaces none, so it names none either.
func TestAnAppendWithoutABlobIsHeldToTheGenerationOnly(t *testing.T) {
	store := seedFullState(t)
	write := stateWriteOf(false)
	write.Blob, write.ExpectedChecksumHex = nil, ""
	if err := store.WriteState(context.Background(), write, liveCaller); err != nil {
		t.Fatalf("append without a blob: %v", err)
	}
	stored, err := store.GetEncryptedBlob(context.Background(), stateAccount)
	if err != nil || string(stored.Ciphertext) != "stored" {
		t.Fatalf("stored blob %q, %v", stored.Ciphertext, err)
	}
}

// A start-over deletes the stored backup, so the store holds it to the name
// even without a blob, which its caller never lets through.
func TestAStartOverWithoutABlobStillNamesTheBackup(t *testing.T) {
	store := seedFullState(t)
	before := dumpState(t, store)
	write := stateWriteOf(true)
	write.Blob, write.ExpectedChecksumHex = nil, ""
	if err := store.WriteState(context.Background(), write, liveCaller); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("got %v, want ErrStaleGeneration", err)
	}
	if after := dumpState(t, store); after != before {
		t.Fatal("a refused start-over changed the state")
	}
}

// packageReplacementOf replaces the recovery package seedFullState stores and
// brings no entry.
func packageReplacementOf(replaced string) StateWrite {
	return StateWrite{
		AccountID:               stateAccount,
		ExpectedRegistryHashHex: registryHash(0),
		ExpectedGeneration:      10,
		Epoch:                   1,
		ReplacedPackageBody:     []byte(replaced),
		RecoveryPackage:         &models.RecoveryPackageV2{RecoveryKeyID: strings.Repeat("e", 32), Epoch: 1, Body: []byte("sealed again"), SigHex: "sig"},
	}
}

// The judgement of the request may be old: the transaction itself holds a
// write without an entry to the package that is stored.
func TestAPackageReplacementIsHeldToTheStoredPackage(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		prepare string
		write   StateWrite
	}{
		"another package was stored meanwhile": {`UPDATE recovery_packages_v2 SET body = 'later'`, packageReplacementOf("package")},
		"none is stored":                       {`DELETE FROM recovery_packages_v2`, packageReplacementOf("package")},
		"none is stored and none is named":     {`DELETE FROM recovery_packages_v2`, packageReplacementOf("")},
		"none is named":                        {`SELECT 1`, packageReplacementOf("")},
	} {
		t.Run(name, func(t *testing.T) {
			store := seedFullState(t)
			if _, err := store.db.Exec(tc.prepare); err != nil {
				t.Fatalf("prepare: %v", err)
			}
			before := dumpState(t, store)
			if err := store.WriteState(ctx, tc.write, liveCaller); !errors.Is(err, ErrRecoveryPackageConflict) {
				t.Fatalf("got %v, want ErrRecoveryPackageConflict", err)
			}
			if after := dumpState(t, store); after != before {
				t.Fatal("a refused write changed the state")
			}
		})
	}

	store := seedFullState(t)
	entries, deliveries := countStateRows(t, store, "device_registry_entries"), countStateRows(t, store, "epoch_key_deliveries")
	if err := store.WriteState(ctx, packageReplacementOf("package"), liveCaller); err != nil {
		t.Fatalf("replace the stored package: %v", err)
	}
	stored, err := store.GetRecoveryPackageV2(ctx, stateAccount)
	if err != nil || string(stored.Body) != "sealed again" {
		t.Fatalf("recovery package %q, %v", stored.Body, err)
	}
	if countStateRows(t, store, "device_registry_entries") != entries || countStateRows(t, store, "epoch_key_deliveries") != deliveries {
		t.Fatal("the write changed more than the package")
	}
	if err := store.WriteState(ctx, packageReplacementOf("package"), liveCaller); !errors.Is(err, ErrRecoveryPackageConflict) {
		t.Fatalf("the same write again: got %v, want ErrRecoveryPackageConflict", err)
	}
}

func TestABlobWriteSurfacesAFailedChecksumLookup(t *testing.T) {
	store := seedFullState(t)
	if _, err := store.db.Exec(`DROP TABLE encrypted_blobs`); err != nil {
		t.Fatalf("drop: %v", err)
	}
	_, err := store.UpsertEncryptedBlobAtRegistry(context.Background(), "caller", registryHash(0), noGenerationCeiling,
		rekeyBlob(11, "v5"), nil, rekeyBlob(10, "stored").ChecksumSHA256)
	if err == nil || errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("got %v, want a store failure", err)
	}
}

func TestManagedPackageWritersRefuseAnAccountWithARegistry(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	seedManagedGuardAccount(t, store, "managed00001")
	seedRegistryState(t, store, "managed00001")
	k1 := stepUpTestPackage("managed00001")
	if err := store.InsertManagedRecoveryKeyPackageIfAbsent(ctx, k1); !errors.Is(err, ErrRegistryExists) {
		t.Fatalf("first package: %v", err)
	}
	if err := store.ReplaceManagedRecoveryKeyPackageExpecting(ctx, k1, k1); !errors.Is(err, ErrRegistryExists) {
		t.Fatalf("replacement: %v", err)
	}
	if countStateRows(t, store, "recovery_key_packages") != 0 {
		t.Fatal("a package was stored")
	}
}

func TestStateReadsAndWritesSurfaceStoreFailures(t *testing.T) {
	ctx := context.Background()
	store := rekeyTestStore(t)
	if _, err := store.db.Exec(`DROP TABLE device_registry_entries`); err != nil {
		t.Fatalf("drop: %v", err)
	}
	for name, err := range map[string]error{
		"write": store.WriteState(ctx, stateWriteOf(true), liveCaller),
		"has": func() error {
			_, err := store.HasRegistry(ctx, stateAccount)
			return err
		}(),
		"package": func() error {
			_, err := store.UpsertRecoveryKeyPackageForSession(ctx, stepUpTestPackage(stateAccount), "hash", false, "caller")
			return err
		}(),
		"blob": func() error {
			_, err := store.UpsertEncryptedBlob(ctx, "caller", noGenerationCeiling, rekeyBlob(1, "v1"))
			return err
		}(),
	} {
		if err == nil || errors.Is(err, ErrRegistryExists) || errors.Is(err, ErrRegistryConflict) {
			t.Fatalf("%s: got %v, want a store failure", name, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := store.WriteState(ctx, stateWriteOf(true), liveCaller); err == nil {
		t.Fatal("expected begin to fail on a closed store")
	}
}
