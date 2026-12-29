package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

var managedCaller = StateGuard{SessionTokenHash: "caller", Managed: true, PermissionHash: "permission-hash"}

// seedManagedState is seedFullState on a managed account with an outstanding
// entry at seq 5 and a permission to start over.
func seedManagedState(t *testing.T) *Store {
	t.Helper()
	store := seedFullState(t)
	for _, statement := range []string{
		`UPDATE accounts SET mode = 'managed', bridge_state_writes = 1`,
		`INSERT INTO managed_expected_entries VALUES ('` + stateAccount + `', 5, 'lost', 100)`,
	} {
		if _, err := store.db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	grantTestPermission(t, store, PermitStartOver)
	return store
}

// seedManagedStateRows writes one row into each table of migration 0021
// directly, so the erase and revoke tests hold one whatever the account's mode.
func seedManagedStateRows(t *testing.T, store *Store, accountID string) {
	t.Helper()
	for _, statement := range []string{
		`INSERT INTO managed_expected_entries VALUES (?, 5, 'lost', 100)`,
		`INSERT INTO replaced_registry_entries VALUES (?, 'replaced')`,
		`INSERT INTO managed_state_permissions VALUES (?, 'hash', 'start_over', 'key', 1)`,
	} {
		if _, err := store.db.Exec(statement, accountID); err != nil {
			t.Fatalf("seed managed state for %s: %v", accountID, err)
		}
	}
}

func grantTestPermission(t *testing.T, store *Store, operation string) {
	t.Helper()
	if err := store.GrantStatePermission(context.Background(), models.StatePermission{
		AccountID: stateAccount, TokenHash: "permission-hash", Operation: operation,
		RecoveryKeyID: strings.Repeat("f", 32), ExpiresAt: store.now().Add(time.Minute),
	}, time.Now()); err != nil {
		t.Fatalf("grant: %v", err)
	}
}

func managedStartOver() StateWrite {
	write := stateWriteOf(true)
	write.RecoveryKeyID = strings.Repeat("f", 32)
	return write
}

// managedReturn is a start-over whose chain contains the outstanding entry it
// names on store.
func managedReturn(t *testing.T, store *Store) StateWrite {
	t.Helper()
	if _, err := store.db.Exec(`UPDATE managed_expected_entries SET seq = 1, entry_hash = 'returned'`); err != nil {
		t.Fatalf("name an entry: %v", err)
	}
	write := managedStartOver()
	write.Entries = registryEntries(0, 3)
	write.Entries[0].EntryHashHex = "first"
	write.Entries[1].EntryHashHex = "returned"
	return write
}

// A start-over that brings the outstanding entry back spends no permission and
// does not note that entry as replaced.
func TestAStartOverThatReturnsTheOutstandingEntry(t *testing.T) {
	store := seedManagedState(t)
	if err := store.WriteState(context.Background(), managedReturn(t, store), managedCaller); err != nil {
		t.Fatalf("start over: %v", err)
	}
	if countStateRows(t, store, "managed_state_permissions") != 1 || countStateRows(t, store, "managed_expected_entries") != 0 {
		t.Fatal("the permission was spent or the outstanding entry stayed")
	}
	var replaced string
	if err := store.db.QueryRow(`SELECT group_concat(entry_hash) FROM replaced_registry_entries`).Scan(&replaced); err != nil {
		t.Fatalf("read replaced names: %v", err)
	}
	if replaced != registryHash(0) {
		t.Fatalf("replaced names are %q, want the stored entry only", replaced)
	}
}

// A fault at any step a managed start-over adds leaves the old state, the
// outstanding entry and the unspent permission.
func TestAFaultInAManagedStartOverSpendsNothing(t *testing.T) {
	permitted := func(*testing.T, *Store) StateWrite { return managedStartOver() }
	for _, tc := range []struct {
		name  string
		step  string
		write func(t *testing.T, store *Store) StateWrite
	}{
		{"permission", "DELETE ON managed_state_permissions", permitted},
		{"replaced names", "INSERT ON replaced_registry_entries", permitted},
		{"outstanding entry", "DELETE ON managed_expected_entries", permitted},
		{"blob", "INSERT ON encrypted_blobs", permitted},
		{"replaced names of a return", "INSERT ON replaced_registry_entries", managedReturn},
		{"second entry of a return", "INSERT ON device_registry_entries WHEN NEW.seq = 1", managedReturn},
		{"blob of a return", "INSERT ON encrypted_blobs", managedReturn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := seedManagedState(t)
			write := tc.write(t, store)
			before := dumpState(t, store)
			if _, err := store.db.Exec(`CREATE TRIGGER fault BEFORE ` + tc.step + ` BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
				t.Fatalf("install fault: %v", err)
			}
			err := store.WriteState(context.Background(), write, managedCaller)
			if err == nil || !strings.Contains(err.Error(), "injected") {
				t.Fatalf("expected the injected fault, got %v", err)
			}
			if dumpState(t, store) != before || countStateRows(t, store, "managed_state_permissions") != 1 ||
				countStateRows(t, store, "managed_expected_entries") != 1 || countStateRows(t, store, "replaced_registry_entries") != 0 {
				t.Fatal("a failed write changed the state")
			}
		})
	}
}

func TestAManagedStartOverKeepsTheReplacedNames(t *testing.T) {
	store := seedManagedState(t)
	if err := store.WriteState(context.Background(), managedStartOver(), managedCaller); err != nil {
		t.Fatalf("start over: %v", err)
	}
	if countStateRows(t, store, "managed_state_permissions") != 0 || countStateRows(t, store, "managed_expected_entries") != 0 {
		t.Fatal("the permission or the outstanding entry survived its use")
	}
	var stored, lost int
	if err := store.db.QueryRow(`SELECT COALESCE(SUM(entry_hash = ?), 0), COALESCE(SUM(entry_hash = 'lost'), 0) FROM replaced_registry_entries`,
		registryHash(0)).Scan(&stored, &lost); err != nil {
		t.Fatalf("read replaced names: %v", err)
	}
	if stored != 1 || lost != 1 {
		t.Fatalf("replaced names hold the stored entry %d and the lost one %d times", stored, lost)
	}
}

// The transaction itself holds a write to the outstanding entry, whatever its
// caller read before.
func TestWritersReCheckTheOutstandingEntry(t *testing.T) {
	ctx := context.Background()
	store := seedManagedState(t)
	if err := store.WriteState(ctx, stateWriteOf(false), managedCaller); !errors.Is(err, ErrNamedEntryMissing) {
		t.Fatalf("append got %v", err)
	}
	if _, err := store.UpsertEncryptedBlobAtRegistry(ctx, "caller", registryHash(0), noGenerationCeiling, rekeyBlob(11, "v5"), nil, rekeyBlob(10, "stored").ChecksumSHA256); !errors.Is(err, ErrNamedEntryMissing) {
		t.Fatalf("blob got %v", err)
	}
	if err := deleteAll(store, "device_registry_entries"); err != nil {
		t.Fatal(err)
	}
	if listed, err := store.HasRegistry(ctx, stateAccount); err != nil || !listed {
		t.Fatalf("a lost registry reads as listed %v, %v", listed, err)
	}
	if _, err := store.InsertRecoveryKeyPackageForSession(ctx, stepUpTestPackage(stateAccount), "caller"); !errors.Is(err, ErrRegistryExists) {
		t.Fatalf("package got %v", err)
	}
}

// A mint without permissions that commits while a write is being judged must
// not leave a registry its owner cannot start over from.
func TestAStateWriteAfterAClosingMintStoresNothing(t *testing.T) {
	store := seedManagedState(t)
	if _, err := store.db.Exec(`UPDATE accounts SET bridge_state_writes = 0`); err != nil {
		t.Fatal(err)
	}
	before := dumpState(t, store)
	if err := store.WriteState(context.Background(), managedStartOver(), managedCaller); !errors.Is(err, ErrStateWritesClosed) {
		t.Fatalf("got %v", err)
	}
	if dumpState(t, store) != before || countStateRows(t, store, "managed_state_permissions") != 1 {
		t.Fatal("a refused write changed the state")
	}
}

// A phrase change up to the outstanding entry is one the managed service
// already remembers; any other spends a permission.
func TestAPhraseChangeSpendsAPermissionUnlessItIsRemembered(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name        string
		outstanding int64
		operation   string
		want        error
		left        int
	}{
		{"remembered", 2, PermitStartOver, nil, 1},
		{"later than the remembered entry", 1, PermitStartOver, ErrStatePermissionRequired, 1},
		{"later, permitted", 1, PermitPhraseChange, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := seedManagedState(t)
			grantTestPermission(t, store, tc.operation)
			if _, err := store.db.Exec(`UPDATE managed_expected_entries SET seq = ?, entry_hash = ?`, tc.outstanding, registryHash(tc.outstanding)); err != nil {
				t.Fatalf("name an entry: %v", err)
			}
			write := stateWriteOf(false)
			write.RecoveryKeyID = strings.Repeat("f", 32)
			for i := range write.Entries {
				write.Entries[i].CosigHex = ""
			}
			write.Entries[1].CosigHex = "cosig"
			if err := store.WriteState(ctx, write, managedCaller); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if left := countStateRows(t, store, "managed_state_permissions"); left != tc.left {
				t.Fatalf("%d permissions left, want %d", left, tc.left)
			}
		})
	}
}

func TestAGrantNeedsALiveManagedAccount(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	for name, tc := range map[string]struct {
		change string
		want   error
	}{
		"self-hosted": {`UPDATE accounts SET mode = 'self_hosted'`, ErrNotFound},
		"lapsed":      {`UPDATE accounts SET lapsed_at = '2026-01-01T00:00:00Z'`, ErrAccountLapsed},
		"revoked":     {`UPDATE accounts SET sessions_revoked_as_of = 9000000000000000000`, ErrManagedAuthorizationRevoked},
	} {
		t.Run(name, func(t *testing.T) {
			store := seedManagedState(t)
			if _, err := store.db.Exec(tc.change); err != nil {
				t.Fatalf("change account: %v", err)
			}
			if err := store.GrantStatePermission(ctx, models.StatePermission{AccountID: stateAccount, ExpiresAt: now}, now); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func deleteAll(store *Store, table string) error {
	_, err := store.db.Exec(`DELETE FROM ` + table) // #nosec G202 -- fixed table names
	return err
}

// Mints arrive in any order; the name authorized last stands, and a name the
// chain answers does not clear an outstanding one.
func TestTheLastAuthorizedNameStands(t *testing.T) {
	ctx := context.Background()
	store := seedManagedState(t)
	mint := func(id string, at int64, head models.RegistryHead) models.ManagedState {
		t.Helper()
		now := time.Now().UTC()
		authorizedAt := time.Unix(0, at)
		state, err := store.CreateSessionForUnlapsedManagedAccount(ctx, ManagedMint{
			Session:     models.Session{ID: id, AccountID: stateAccount, TokenHash: id, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)},
			MaxSessions: 10, AuthorizedAt: &authorizedAt, ExpectedEntry: &head,
		})
		if err != nil {
			t.Fatalf("mint %s: %v", id, err)
		}
		return state
	}
	outstanding := func() models.RegistryHead {
		t.Helper()
		head, err := store.ReadStateHead(ctx, stateAccount)
		if err != nil || head.ExpectedEntry == nil {
			t.Fatalf("outstanding entry %v, %v", head.ExpectedEntry, err)
		}
		return *head.ExpectedEntry
	}
	mint("older", 50, models.RegistryHead{Seq: 4, EntryHashHex: "older"})
	if got := outstanding(); got.EntryHashHex != "lost" {
		t.Fatalf("an older mint replaced the name: %+v", got)
	}
	if state := mint("stored", 200, models.RegistryHead{Seq: 0, EntryHashHex: registryHash(0)}); !state.NamedEntryMissing {
		t.Fatal("a stored name cleared the outstanding one")
	}
	mint("newer", 300, models.RegistryHead{Seq: 6, EntryHashHex: "newer"})
	if got := outstanding(); got != (models.RegistryHead{Seq: 6, EntryHashHex: "newer"}) {
		t.Fatalf("a newer mint did not replace the name: %+v", got)
	}
}

func TestEndingManagedAccessDropsThePermission(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	for name, end := range map[string]func(store *Store) error{
		"revoke": func(store *Store) error { return store.DeleteManagedAccountSessions(ctx, stateAccount, nil) },
		"lapse": func(store *Store) error {
			return store.ApplyEntitlementSignal(ctx, stateAccount, EntitlementSignal{AsOf: now, ReceivedAt: now})
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := seedManagedState(t)
			if err := end(store); err != nil {
				t.Fatalf("end access: %v", err)
			}
			if countStateRows(t, store, "managed_state_permissions") != 0 {
				t.Fatal("the permission outlived the sessions")
			}
			if countStateRows(t, store, "managed_expected_entries") != 1 {
				t.Fatal("the outstanding entry was forgotten")
			}

			faulty := seedManagedState(t)
			if _, err := faulty.db.Exec(`DROP TABLE managed_state_permissions`); err != nil {
				t.Fatalf("drop table: %v", err)
			}
			if err := end(faulty); err == nil {
				t.Fatal("a failed delete was reported as done")
			}
			if countStateRows(t, faulty, "sessions") == 0 {
				t.Fatal("a failed end of access was half done")
			}
		})
	}
}

func TestEndManagedSessionsKeepsSelfHostedOnes(t *testing.T) {
	ctx := context.Background()
	store := seedManagedState(t)
	seedFaultInjectionAccount(t, store, "self-hosted")
	seedChangePasswordSession(t, store, "self-hosted", "kept")
	before := dumpState(t, store)

	// A mint between two calls: each call ends what it finds.
	for start, want := range []int64{1, 0, 2} {
		if start == 2 {
			seedChangePasswordSession(t, store, stateAccount, "minted")
			seedChangePasswordSession(t, store, stateAccount, "minted-too")
		}
		ended, err := store.EndManagedSessions(ctx)
		if err != nil || ended != want {
			t.Fatalf("start %d ended %d sessions, error %v; want %d", start, ended, err, want)
		}
		if countStateRows(t, store, "sessions") != 1 || countStateRows(t, store, "managed_state_permissions") != 0 {
			t.Fatalf("start %d left a managed session or a permission, or ended a self-hosted session", start)
		}
		if _, err := store.FindSessionByTokenHash(ctx, "kept"); err != nil {
			t.Fatalf("start %d: the self-hosted session is gone: %v", start, err)
		}
	}
	if dumpState(t, store) != before || countStateRows(t, store, "managed_expected_entries") != 1 {
		t.Fatal("ending sessions changed what the account stores")
	}
}

func TestAFailedEndOfManagedSessionsEndsNone(t *testing.T) {
	for _, table := range []string{"sessions", "managed_state_permissions"} {
		t.Run(table, func(t *testing.T) {
			store := seedManagedState(t)
			if _, err := store.db.Exec(`CREATE TRIGGER fault BEFORE DELETE ON ` + table + ` BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil { // #nosec G202 -- fixed table names
				t.Fatalf("install fault: %v", err)
			}
			if _, err := store.EndManagedSessions(context.Background()); err == nil || !strings.Contains(err.Error(), "injected") {
				t.Fatalf("got %v, want the injected fault", err)
			}
			if countStateRows(t, store, "sessions") != 1 || countStateRows(t, store, "managed_state_permissions") != 1 {
				t.Fatal("a failed end of managed sessions was half done")
			}
		})
	}
}

func TestAGrantDropsExpiredPermissions(t *testing.T) {
	store := seedManagedState(t)
	if _, err := store.db.Exec(`
INSERT INTO accounts (id, login, password_hash, recovery_code_hash, mode, premium_active, created_at) VALUES ('other', 'other', '', '', 'managed', 1, '');
INSERT INTO managed_state_permissions VALUES ('other', 'h', 'start_over', 'k', 1)`); err != nil {
		t.Fatalf("seed expired permission: %v", err)
	}
	grantTestPermission(t, store, PermitPhraseChange)
	if got := countStateRows(t, store, "managed_state_permissions"); got != 1 {
		t.Fatalf("%d permissions stored, want the new one only", got)
	}
}

func TestManagedStateSurfacesStoreFaults(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	entry := &models.RegistryHead{EntryHashHex: "x"}
	mint := func(store *Store) error {
		_, err := store.CreateSessionForUnlapsedManagedAccount(ctx, ManagedMint{
			Session:     models.Session{ID: "s", AccountID: stateAccount, TokenHash: "s", CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)},
			MaxSessions: 10, AuthorizedAt: &now, StateWrites: true, ExpectedEntry: entry,
		})
		return err
	}
	grant := func(store *Store) error {
		return store.GrantStatePermission(ctx, models.StatePermission{AccountID: stateAccount, ExpiresAt: now}, now)
	}
	blob := func(store *Store) error {
		_, err := store.UpsertEncryptedBlobAtRegistry(ctx, "caller", registryHash(0), noGenerationCeiling, rekeyBlob(11, "v5"), nil, rekeyBlob(10, "stored").ChecksumSHA256)
		return err
	}
	listed := func(store *Store) error {
		_, err := store.HasRegistry(ctx, stateAccount)
		return err
	}
	for name, tc := range map[string]struct {
		fault string
		call  func(store *Store) error
	}{
		"mint opens writes":     {`CREATE TRIGGER fault BEFORE UPDATE OF bridge_state_writes ON accounts BEGIN SELECT RAISE(ABORT, 'x'); END`, mint},
		"mint names an entry":   {`DROP TABLE replaced_registry_entries`, mint},
		"mint reads the state":  {`DROP TABLE recovery_packages_v2`, mint},
		"grant drops expired":   {`DROP TABLE managed_state_permissions`, grant},
		"grant stores":          {`CREATE TRIGGER fault BEFORE UPDATE ON managed_state_permissions BEGIN SELECT RAISE(ABORT, 'x'); END`, grant},
		"grant finds account":   {`DROP TABLE managed_revoke_tombstones`, grant},
		"blob":                  {`DROP TABLE managed_expected_entries`, blob},
		"protocol 1 write":      {`DROP TABLE managed_expected_entries`, listed},
		"grant on a closed one": {"", func(store *Store) error { _ = store.Close(); return grant(store) }},
		"end on a closed one": {"", func(store *Store) error {
			_ = store.Close()
			_, err := store.EndManagedSessions(ctx)
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			store := seedManagedState(t)
			if tc.fault != "" {
				if _, err := store.db.Exec(tc.fault); err != nil {
					t.Fatalf("install fault: %v", err)
				}
			}
			if err := tc.call(store); err == nil {
				t.Fatal("the fault was swallowed")
			}
		})
	}
}
