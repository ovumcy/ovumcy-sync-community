package db

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// inTx runs write in a transaction, committing only when it succeeds.
func inTx(t *testing.T, store *Store, write func(ctx context.Context, tx *sql.Tx) error) error {
	t.Helper()
	ctx := context.Background()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := write(ctx, tx); err != nil {
		if rollbackErr := tx.Rollback(); rollbackErr != nil {
			t.Fatalf("rollback: %v", rollbackErr)
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	return nil
}

// registryEntries makes count opaque entries from seq from on. The store never
// parses a body, so any bytes do.
func registryEntries(from, count int64) []models.RegistryEntry {
	entries := make([]models.RegistryEntry, 0, count)
	for seq := from; seq < from+count; seq++ {
		entries = append(entries, models.RegistryEntry{
			Seq: seq, Epoch: 1, EntryHashHex: registryHash(seq), Body: []byte{0x00, 0xff, byte(seq)}, SigHex: "sig",
		})
	}
	return entries
}

func registryHash(seq int64) string {
	return strings.Repeat(string(rune('a'+seq)), 64)
}

func registryDelivery(recipient string, epoch int64) models.EpochDelivery {
	return models.EpochDelivery{RecipientID: recipient, Epoch: epoch, Body: []byte("to " + recipient), SigHex: "sig-" + recipient}
}

func appendRegistry(t *testing.T, store *Store, accountID, expected string, entries []models.RegistryEntry) error {
	t.Helper()
	return inTx(t, store, func(ctx context.Context, tx *sql.Tx) error {
		return appendRegistryEntries(ctx, tx, accountID, expected, entries)
	})
}

// seedRegistryState gives the account a row in every protocol 2 table.
func seedRegistryState(t *testing.T, store *Store, accountID string) {
	t.Helper()
	if err := inTx(t, store, func(ctx context.Context, tx *sql.Tx) error {
		if err := appendRegistryEntries(ctx, tx, accountID, "", registryEntries(0, 1)); err != nil {
			return err
		}
		if err := storeEpochDeliveries(ctx, tx, accountID, 1, []models.EpochDelivery{registryDelivery("device-a", 1)}); err != nil {
			return err
		}
		if err := storeRecoveryPackageV2(ctx, tx, accountID, models.RecoveryPackageV2{
			RecoveryKeyID: strings.Repeat("e", 32), Epoch: 1, Body: []byte("package"), SigHex: "sig",
		}); err != nil {
			return err
		}
		return insertHeaders(ctx, tx, accountID, 10, 1)
	}); err != nil {
		t.Fatalf("seed registry state for %s: %v", accountID, err)
	}
}

func mustListRegistry(t *testing.T, store *Store, accountID string, fromSeq int64, maxBytes int) models.RegistryPage {
	t.Helper()
	page, err := store.ListRegistryEntries(context.Background(), accountID, fromSeq, maxBytes)
	if err != nil {
		t.Fatalf("list registry entries: %v", err)
	}
	return page
}

func seqsOf(page models.RegistryPage) []int64 {
	seqs := []int64{}
	for _, entry := range page.Entries {
		seqs = append(seqs, entry.Seq)
	}
	return seqs
}

func TestMigration0020CreatesTheRegistryTables(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	for _, tc := range []struct {
		table   string
		columns []string
		primary []string
	}{
		{"device_registry_entries", []string{"account_id", "seq", "epoch", "entry_hash", "sig", "cosig", "body"}, []string{"account_id", "seq"}},
		{"epoch_key_deliveries", []string{"account_id", "recipient_id", "epoch", "sig", "body"}, []string{"account_id", "recipient_id"}},
		{"recovery_packages_v2", []string{"account_id", "recovery_key_id", "epoch", "sig", "body"}, []string{"account_id"}},
		// Migration 0021 adds what the managed bridge says about them.
		{"managed_expected_entries", []string{"account_id", "seq", "entry_hash", "named_as_of"}, []string{"account_id"}},
		{"replaced_registry_entries", []string{"account_id", "entry_hash"}, []string{"account_id", "entry_hash"}},
		{"managed_state_permissions", []string{"account_id", "token_hash", "operation", "recovery_key_id", "valid_until"}, []string{"account_id"}},
		// Migration 0022 adds the header log.
		{"backup_headers", []string{"account_id", "counter", "record"}, []string{"account_id", "counter"}},
	} {
		rows, err := store.db.QueryContext(ctx, `SELECT name, pk FROM pragma_table_info(?) ORDER BY cid`, tc.table)
		if err != nil {
			t.Fatalf("%s: table info: %v", tc.table, err)
		}
		var columns, primary []string
		for rows.Next() {
			var name string
			var pk int
			if err := rows.Scan(&name, &pk); err != nil {
				t.Fatalf("%s: scan column: %v", tc.table, err)
			}
			columns = append(columns, name)
			if pk > 0 {
				primary = append(primary, name)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("%s: columns: %v", tc.table, err)
		}
		_ = rows.Close()
		if !slices.Equal(columns, tc.columns) || !slices.Equal(primary, tc.primary) {
			t.Fatalf("%s: columns %v, primary key %v", tc.table, columns, primary)
		}

		var parent, onDelete string
		if err := store.db.QueryRowContext(ctx,
			`SELECT "table", on_delete FROM pragma_foreign_key_list(?)`, tc.table).Scan(&parent, &onDelete); err != nil {
			t.Fatalf("%s: foreign key: %v", tc.table, err)
		}
		if parent != "accounts" || onDelete != "CASCADE" {
			t.Fatalf("%s: foreign key = %s ON DELETE %s", tc.table, parent, onDelete)
		}
	}
}

// openStoreBefore opens a new database with every migration older than version.
func openStoreBefore(t *testing.T, version string) *Store {
	t.Helper()
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "previous.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.db.ExecContext(ctx, `CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	files, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		t.Fatalf("list migrations: %v", err)
	}
	for _, file := range files {
		if file.Name() >= version {
			break
		}
		if err := applyMigration(ctx, store.db, file.Name()); err != nil {
			t.Fatalf("apply %s: %v", file.Name(), err)
		}
	}
	return store
}

// A database at 0019 with an account in it keeps every row through 0020, has no
// registry afterwards, and takes one.
func TestMigration0020KeepsAPopulatedPreviousSchema(t *testing.T) {
	ctx := context.Background()
	store := openStoreBefore(t, "0020")

	now := time.Now().UTC().Round(0)
	account := models.Account{ID: "old", Login: "old@example.com", PasswordHash: "hash", Mode: "self_hosted", CreatedAt: now}
	if err := store.CreateAccountWithSession(ctx, account,
		models.Session{ID: "old-session", AccountID: "old", TokenHash: "old-token", CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)},
	); err != nil {
		t.Fatalf("create account: %v", err)
	}
	// The public blob write looks for a registry, which this schema lacks.
	if err := inTx(t, store, func(ctx context.Context, tx *sql.Tx) error {
		return writeEncryptedBlob(ctx, tx, noGenerationCeiling, models.EncryptedBlob{
			AccountID: "old", SchemaVersion: 5, Generation: 7, ChecksumSHA256: "aa", Ciphertext: []byte("v1 backup"), CiphertextSize: 9, UpdatedAt: now,
		}, nil)
	}); err != nil {
		t.Fatalf("store blob: %v", err)
	}
	v1Package := models.RecoveryKeyPackage{
		AccountID: "old", Algorithm: "xchacha20poly1305", KDF: "bip39_seed_hkdf_sha256", MnemonicWordCount: 12,
		WrapNonceHex: "aa", WrappedMasterKeyHex: "bb", PhraseFingerprintHex: "cc", UpdatedAt: now,
	}
	if _, err := store.UpsertRecoveryKeyPackage(ctx, v1Package); err != nil {
		t.Fatalf("store recovery key package: %v", err)
	}

	if err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("upgrade: %v", err)
	}

	if after, err := store.FindAccountByID(ctx, "old"); err != nil || !reflect.DeepEqual(after, account) {
		t.Fatalf("account after the upgrade = %#v, %v", after, err)
	}
	if _, err := store.FindSessionByTokenHash(ctx, "old-token"); err != nil {
		t.Fatalf("session after the upgrade: %v", err)
	}
	if blob, err := store.GetEncryptedBlob(ctx, "old"); err != nil || blob.Generation != 7 || string(blob.Ciphertext) != "v1 backup" {
		t.Fatalf("blob after the upgrade = %#v, %v", blob, err)
	}
	if stored, err := store.GetRecoveryKeyPackage(ctx, "old"); err != nil || stored.PhraseFingerprintHex != "cc" {
		t.Fatalf("v1 package after the upgrade = %#v, %v", stored, err)
	}
	if page := mustListRegistry(t, store, "old", 0, 1<<20); page.Newest != nil || len(page.Entries) != 0 {
		t.Fatalf("an upgraded account has a registry: %#v", page)
	}

	seedRegistryState(t, store, "old")
	if err := store.DeleteAccountForSession(ctx, "old", "hash", false, "old-token"); err != nil {
		t.Fatalf("delete account: %v", err)
	}
	for _, table := range registryStateTables {
		if rows := countAccountRows(t, store, table, "old"); rows != 0 {
			t.Fatalf("%s keeps %d rows of a deleted account", table, rows)
		}
	}
}

func TestAppendRegistryEntriesOnlyFollowsTheExpectedNewestEntry(t *testing.T) {
	store := openTestStore(t)
	for _, id := range []string{"owner", "other"} {
		seedFaultInjectionAccount(t, store, id)
	}
	if err := appendRegistry(t, store, "owner", "", registryEntries(0, 2)); err != nil {
		t.Fatalf("append two entries to an empty registry: %v", err)
	}

	for _, tc := range []struct {
		name     string
		expected string
		entries  []models.RegistryEntry
	}{
		{"none expected, two stored", "", registryEntries(0, 1)},
		{"none expected, right seq", "", registryEntries(2, 1)},
		{"an older entry expected", registryHash(0), registryEntries(2, 1)},
		{"an unknown entry expected", registryHash(9), registryEntries(2, 1)},
		{"seq stored already", registryHash(1), registryEntries(1, 1)},
		{"seq leaves a gap", registryHash(1), registryEntries(3, 1)},
		{"second of two leaves a gap", registryHash(1), append(registryEntries(2, 1), registryEntries(4, 1)...)},
	} {
		if err := appendRegistry(t, store, "owner", tc.expected, tc.entries); !errors.Is(err, ErrRegistryConflict) {
			t.Fatalf("%s: got %v, want %v", tc.name, err, ErrRegistryConflict)
		}
		if got := seqsOf(mustListRegistry(t, store, "owner", 0, 1<<20)); !slices.Equal(got, []int64{0, 1}) {
			t.Fatalf("%s: stored seqs %v after a refusal", tc.name, got)
		}
	}

	if err := appendRegistry(t, store, "owner", registryHash(1), registryEntries(2, 1)); err != nil {
		t.Fatalf("append the next entry: %v", err)
	}
	if err := appendRegistry(t, store, "other", "", registryEntries(0, 1)); err != nil {
		t.Fatalf("another account's first entry: %v", err)
	}
	if got := seqsOf(mustListRegistry(t, store, "other", 0, 1<<20)); !slices.Equal(got, []int64{0}) {
		t.Fatalf("another account lists %v", got)
	}
}

func TestListRegistryEntriesPagesBySeqAndSize(t *testing.T) {
	store := openTestStore(t)
	seedFaultInjectionAccount(t, store, "owner")
	entries := registryEntries(0, 4)
	entries[3].CosigHex = "cosig"
	if err := appendRegistry(t, store, "owner", "", entries); err != nil {
		t.Fatalf("append: %v", err)
	}

	for _, tc := range []struct {
		name     string
		from     int64
		maxBytes int
		want     []int64
	}{
		{"all", 0, 1 << 20, []int64{0, 1, 2, 3}},
		{"from the middle", 2, 1 << 20, []int64{2, 3}},
		{"two bodies fit", 0, 6, []int64{0, 1}},
		{"one body is over the limit", 1, 2, []int64{1}},
		{"past the newest", 4, 1 << 20, []int64{}},
	} {
		page := mustListRegistry(t, store, "owner", tc.from, tc.maxBytes)
		if got := seqsOf(page); !slices.Equal(got, tc.want) {
			t.Fatalf("%s: seqs %v, want %v", tc.name, got, tc.want)
		}
		if page.Newest == nil || page.Newest.Seq != 3 || page.Newest.EntryHashHex != registryHash(3) {
			t.Fatalf("%s: newest %#v", tc.name, page.Newest)
		}
	}
	if got := mustListRegistry(t, store, "owner", 2, 1<<20).Entries; !reflect.DeepEqual(got, entries[2:]) {
		t.Fatalf("stored entries changed: %#v", got)
	}

	bodies, err := store.RegistryBodies(context.Background(), "owner")
	if err != nil || len(bodies) != 4 {
		t.Fatalf("bodies: %d, %v", len(bodies), err)
	}
	for i, body := range bodies {
		if !bytes.Equal(body, entries[i].Body) {
			t.Fatalf("body %d changed", i)
		}
	}
}

func TestStoreEpochDeliveriesKeepsOnlyTheCurrentEpoch(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	for _, id := range []string{"owner", "other"} {
		seedFaultInjectionAccount(t, store, id)
	}
	storeDeliveries := func(accountID string, epoch int64, recipients ...string) {
		t.Helper()
		var deliveries []models.EpochDelivery
		for _, recipient := range recipients {
			deliveries = append(deliveries, registryDelivery(recipient, epoch))
		}
		if err := inTx(t, store, func(ctx context.Context, tx *sql.Tx) error {
			return storeEpochDeliveries(ctx, tx, accountID, epoch, deliveries)
		}); err != nil {
			t.Fatalf("store deliveries: %v", err)
		}
	}
	storeDeliveries("other", 1, "a")
	storeDeliveries("owner", 1, "a", "b")
	storeDeliveries("owner", 1, "c")
	for _, recipient := range []string{"a", "b", "c"} {
		if got, err := store.GetEpochDelivery(ctx, "owner", recipient); err != nil || !reflect.DeepEqual(got, registryDelivery(recipient, 1)) {
			t.Fatalf("delivery to %s = %#v, %v", recipient, got, err)
		}
	}

	storeDeliveries("owner", 2, "a", "c")
	if _, err := store.GetEpochDelivery(ctx, "owner", "b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a device left out of the new epoch keeps a delivery: %v", err)
	}
	if got, err := store.GetEpochDelivery(ctx, "owner", "a"); err != nil || got.Epoch != 2 {
		t.Fatalf("delivery after the epoch change = %#v, %v", got, err)
	}
	if got, err := store.GetEpochDelivery(ctx, "other", "a"); err != nil || got.Epoch != 1 {
		t.Fatalf("another account's delivery = %#v, %v", got, err)
	}
	if _, err := store.GetEpochDelivery(ctx, "other", "c"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a delivery is readable from another account: %v", err)
	}
}

func TestRecoveryPackageV2IsReplacedAndScopedToItsAccount(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	for _, id := range []string{"owner", "other"} {
		seedFaultInjectionAccount(t, store, id)
	}
	for epoch := int64(1); epoch <= 2; epoch++ {
		want := models.RecoveryPackageV2{RecoveryKeyID: registryHash(epoch)[:32], Epoch: epoch, Body: []byte{byte(epoch)}, SigHex: "sig"}
		if err := inTx(t, store, func(ctx context.Context, tx *sql.Tx) error {
			return storeRecoveryPackageV2(ctx, tx, "owner", want)
		}); err != nil {
			t.Fatalf("store package: %v", err)
		}
		if got, err := store.GetRecoveryPackageV2(ctx, "owner"); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("package = %#v, %v", got, err)
		}
	}
	if _, err := store.GetRecoveryPackageV2(ctx, "other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a package is readable from another account: %v", err)
	}
}

func TestDeleteRegistryStateClearsOneAccountInTheCallersTransaction(t *testing.T) {
	store := openTestStore(t)
	for _, id := range []string{"owner", "other"} {
		seedFaultInjectionAccount(t, store, id)
		seedRegistryState(t, store, id)
	}
	rows := func(accountID string) (total int) {
		for _, table := range registryStateTables {
			total += countAccountRows(t, store, table, accountID)
		}
		return total
	}

	stop := errors.New("later step fails")
	if err := inTx(t, store, func(ctx context.Context, tx *sql.Tx) error {
		if err := deleteRegistryState(ctx, tx, "owner"); err != nil {
			return err
		}
		return stop
	}); !errors.Is(err, stop) {
		t.Fatalf("got %v", err)
	}
	// seedRegistryState stores one row in each table.
	if rows("owner") != len(registryStateTables) {
		t.Fatal("a rolled back start-over erased the old state")
	}

	if err := inTx(t, store, func(ctx context.Context, tx *sql.Tx) error { return deleteRegistryState(ctx, tx, "owner") }); err != nil {
		t.Fatalf("delete state: %v", err)
	}
	if rows("owner") != 0 || rows("other") != len(registryStateTables) {
		t.Fatalf("rows left: owner %d, other %d", rows("owner"), rows("other"))
	}
	if err := appendRegistry(t, store, "owner", "", registryEntries(0, 1)); err != nil {
		t.Fatalf("a new chain after the start-over: %v", err)
	}
}

func TestRegistryStoreSurfacesFailures(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		table string
		calls map[string]func(store *Store) error
	}{
		{"device_registry_entries", map[string]func(store *Store) error{
			"list":   func(store *Store) error { _, err := store.ListRegistryEntries(ctx, "owner", 0, 1); return err },
			"bodies": func(store *Store) error { _, err := store.RegistryBodies(ctx, "owner"); return err },
			"append": func(store *Store) error { return appendRegistry(t, store, "owner", "", registryEntries(0, 1)) },
			"delete": func(store *Store) error {
				return inTx(t, store, func(ctx context.Context, tx *sql.Tx) error { return deleteRegistryState(ctx, tx, "owner") })
			},
		}},
		{"epoch_key_deliveries", map[string]func(store *Store) error{
			"read": func(store *Store) error { _, err := store.GetEpochDelivery(ctx, "owner", "a"); return err },
			"store": func(store *Store) error {
				return inTx(t, store, func(ctx context.Context, tx *sql.Tx) error { return storeEpochDeliveries(ctx, tx, "owner", 1, nil) })
			},
		}},
		{"recovery_packages_v2", map[string]func(store *Store) error{
			"read": func(store *Store) error { _, err := store.GetRecoveryPackageV2(ctx, "owner"); return err },
			"store": func(store *Store) error {
				return inTx(t, store, func(ctx context.Context, tx *sql.Tx) error {
					return storeRecoveryPackageV2(ctx, tx, "owner", models.RecoveryPackageV2{RecoveryKeyID: "id", Body: []byte("b"), SigHex: "s"})
				})
			},
		}},
	} {
		store, dbPath := newFileBackedTestStore(t)
		seedFaultInjectionAccount(t, store, "owner")
		dropTable(t, dbPath, tc.table)
		for name, call := range tc.calls {
			if err := call(store); err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrRegistryConflict) {
				t.Errorf("%s without %s: got %v, want a store failure", name, tc.table, err)
			}
		}
	}
}

// A row whose owner does not exist is refused, so a write racing an account
// erase cannot leave protocol 2 rows behind.
func TestRegistryRowsNeedAnAccount(t *testing.T) {
	store := openTestStore(t)
	if err := appendRegistry(t, store, "gone", "", registryEntries(0, 1)); err == nil {
		t.Fatal("an entry was stored for an account that does not exist")
	}
	if err := inTx(t, store, func(ctx context.Context, tx *sql.Tx) error {
		return storeEpochDeliveries(ctx, tx, "gone", 1, []models.EpochDelivery{registryDelivery("a", 1)})
	}); err == nil {
		t.Fatal("a delivery was stored for an account that does not exist")
	}
}

// A sort would load every body of the chain, up to 32 MB, to answer one page.
func TestListRegistryEntriesReadsInIndexOrder(t *testing.T) {
	store := openTestStore(t)
	rows, err := store.db.QueryContext(context.Background(), `EXPLAIN QUERY PLAN `+listRegistryEntriesSQL, "owner", 0)
	if err != nil {
		t.Fatalf("query plan: %v", err)
	}
	defer func() { _ = rows.Close() }()
	steps := 0
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		steps++
		if strings.Contains(detail, "TEMP B-TREE") || strings.HasPrefix(detail, "SCAN device_registry_entries") {
			t.Fatalf("a page does not follow the index: %s", detail)
		}
	}
	if err := rows.Err(); err != nil || steps == 0 {
		t.Fatalf("plan has %d steps, %v", steps, err)
	}
}

// A stored column of the wrong type is a read error, never an empty registry.
func TestListRegistryEntriesSurfacesACorruptRow(t *testing.T) {
	store := openTestStore(t)
	seedFaultInjectionAccount(t, store, "owner")
	if err := appendRegistry(t, store, "owner", "", registryEntries(0, 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := store.db.ExecContext(context.Background(), `UPDATE device_registry_entries SET epoch = 'not a number'`); err != nil {
		t.Fatalf("corrupt row: %v", err)
	}
	if page, err := store.ListRegistryEntries(context.Background(), "owner", 0, 1<<20); err == nil {
		t.Fatalf("a corrupt row reads as %#v", page)
	}
}
