package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ovumcy/ovumcy-sync-community/internal/config"
	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// migratedForServe prepares an empty server whose address is taken, so a serve
// that gets past every check before it listens ends with a listen error.
func migratedForServe(t *testing.T) (dbPath string) {
	t.Helper()
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = taken.Close() })
	dbPath = filepath.Join(t.TempDir(), "community.sqlite")
	t.Setenv("DB_PATH", dbPath)
	t.Setenv("BIND_ADDR", taken.Addr().String())
	if err := run([]string{"migrate"}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return dbPath
}

// startSignInKeys runs the step of a start that opens the keys. A whole serve
// that gets past it leaves its sweep loops running after the test.
func startSignInKeys(t *testing.T, dbPath string, fieldKey []byte) {
	t.Helper()
	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = store.Close() }()
	server, err := openSignInKeys(context.Background(), store, config.Config{FieldEncryptionKey: fieldKey})
	if err != nil || server == nil {
		t.Fatalf("start: %v, %v", server != nil, err)
	}
}

func TestSignInKeysThatDoNotOpenStopTheStart(t *testing.T) {
	dbPath := migratedForServe(t)
	right, wrong := hex.EncodeToString(fieldKeyWithDistinctBytes(32)), hex.EncodeToString(fieldKeyWithDistinctBytes(31))
	logs := captureLog(t)

	for _, start := range []string{"first", "second"} {
		logs.Reset()
		startSignInKeys(t, dbPath, nil)
		if !strings.Contains(logs.String(), "WARNING: FIELD_ENCRYPTION_KEY is not set") {
			t.Fatalf("the %s start is silent about unencrypted keys: %q", start, logs.String())
		}
	}

	logs.Reset()
	startSignInKeys(t, dbPath, fieldKeyWithDistinctBytes(32))
	if strings.Contains(logs.String(), "WARNING") || !strings.Contains(logs.String(), "are encrypted under FIELD_ENCRYPTION_KEY now") {
		t.Fatalf("start with the variable: log %q", logs.String())
	}
	logs.Reset()
	startSignInKeys(t, dbPath, fieldKeyWithDistinctBytes(32))
	if logs.Len() != 0 {
		t.Fatalf("the next start with it: log %q", logs.String())
	}

	for name, value := range map[string]string{"another key": wrong, "no key": ""} {
		t.Setenv("FIELD_ENCRYPTION_KEY", value)
		err := run([]string{"serve"})
		if err == nil || !strings.Contains(err.Error(), "sign_in_keys_locked") || !strings.Contains(err.Error(), "FIELD_ENCRYPTION_KEY") || !strings.Contains(err.Error(), "replace-sign-in-keys") {
			t.Fatalf("%s: got %v, want a refusal that names the variable and the command", name, err)
		}
		if strings.Contains(err.Error(), wrong) || strings.Contains(err.Error(), right) {
			t.Fatalf("%s: the error shows a field key", name)
		}
	}

	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if keys, err := services.OpenSignInKeys(context.Background(), store, fieldKeyWithDistinctBytes(32), nil); err != nil || len(keys.Sets) != 1 {
		t.Fatalf("the refused starts changed the keys: %d sets, %v", len(keys.Sets), err)
	}
}

func TestReplaceSignInKeysCommand(t *testing.T) {
	dbPath := migratedForServe(t)
	right, wrong := fieldKeyWithDistinctBytes(32), fieldKeyWithDistinctBytes(31)
	startSignInKeys(t, dbPath, right)

	for _, step := range []struct {
		name string
		key  []byte
		args []string
		want string
	}{
		{"report", wrong, nil, "sign_in_keys_opened=0\nsign_in_keys_lost=1\nsign_in_keys_replaced=false\n"},
		{"report again", right, nil, "sign_in_keys_opened=1\nsign_in_keys_lost=0\nsign_in_keys_replaced=false\n"},
		{"the loss alone is no confirmation", wrong, []string{"-delete-lost"}, "sign_in_keys_opened=0\nsign_in_keys_lost=1\nsign_in_keys_replaced=false\n"},
		{"replace", wrong, []string{"-confirm", "-delete-lost"}, "sign_in_keys_opened=0\nsign_in_keys_lost=1\nsign_in_keys_replaced=true\nsign_in_keys_encrypted=true\n"},
		{"after it", wrong, nil, "sign_in_keys_opened=1\nsign_in_keys_lost=0\nsign_in_keys_replaced=false\n"},
		{"without the variable", nil, nil, "sign_in_keys_opened=0\nsign_in_keys_lost=1\nsign_in_keys_replaced=false\n"},
	} {
		var out bytes.Buffer
		if err := runReplaceSignInKeys(config.Config{DBPath: dbPath, FieldEncryptionKey: step.key}, step.args, &out); err != nil || out.String() != step.want {
			t.Fatalf("%s: got %q, %v; want %q", step.name, out.String(), err, step.want)
		}
	}

	// Neither a wrong nor a forgotten variable costs the keys unasked.
	for name, tc := range map[string]struct {
		key  []byte
		args []string
	}{
		"a wrong variable":     {right, []string{"-confirm"}},
		"a forgotten variable": {nil, []string{"-confirm", "-delete-lost"}},
	} {
		var out bytes.Buffer
		if err := runReplaceSignInKeys(config.Config{DBPath: dbPath, FieldEncryptionKey: tc.key}, tc.args, &out); !errors.Is(err, services.ErrSignInKeysLocked) || !strings.Contains(err.Error(), "1 stored key sets do not open") || out.Len() != 0 {
			t.Fatalf("%s: got %v, reported %q", name, err, out.String())
		}
	}

	t.Setenv("FIELD_ENCRYPTION_KEY", hex.EncodeToString(wrong))
	if err := run([]string{"replace-sign-in-keys"}); err != nil {
		t.Fatalf("through the command line: %v", err)
	}
}

// A database with records of the OPAQUE sign-in and no keys stops the start with
// both ways out named. The command is one of them.
func TestRecordsWithoutKeysStopServe(t *testing.T) {
	dbPath := migratedForServe(t)
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := raw.Exec(`INSERT INTO accounts (id, login, password_hash, mode, created_at) VALUES ('a', 'a@example.com', 'opaque1$k$1$', 'self_hosted', '2026-12-30T00:00:00Z')`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	err = run([]string{"serve"})
	for _, want := range []string{"sign_in_keys_missing", "restore the database from a backup", "replace-sign-in-keys -confirm", "recovery code"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q in it", err, want)
		}
	}

	var out bytes.Buffer
	if err := runReplaceSignInKeys(config.Config{DBPath: dbPath}, []string{"-confirm"}, &out); err != nil {
		t.Fatalf("new keys on purpose: %v", err)
	}
	startSignInKeys(t, dbPath, nil)
}

// A record whose key set is gone stops nothing, but every start says how many
// people are shut out until they reset their password.
func TestAStartWarnsOfRecordsWhoseKeysAreGone(t *testing.T) {
	const warning = "WARN WARNING: 1 accounts or held password resets need a set of the server's sign-in keys"
	dbPath := migratedForServe(t)
	fieldKey := fieldKeyWithDistinctBytes(32)
	startSignInKeys(t, dbPath, fieldKey)
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := raw.Exec(`INSERT INTO accounts (id, login, password_hash, mode, created_at)
		SELECT 'a', 'a@example.com', 'opaque1$' || key_id || '$1$', 'self_hosted', '2026-12-30T00:00:00Z' FROM opaque_server_keys`); err != nil {
		t.Fatalf("insert: %v", err)
	}

	logs := captureLog(t)
	startSignInKeys(t, dbPath, fieldKey)
	if logs.Len() != 0 {
		t.Fatalf("a record whose key set is stored: log %q", logs.String())
	}
	if _, err := raw.Exec(`UPDATE accounts SET password_hash = 'opaque1$00112233445566aa$1$'`); err != nil {
		t.Fatalf("update: %v", err)
	}
	for _, start := range []string{"first", "second"} {
		logs.Reset()
		startSignInKeys(t, dbPath, fieldKey)
		if !strings.Contains(logs.String(), warning) {
			t.Fatalf("the %s start: log %q, want %q in it", start, logs.String(), warning)
		}
		for _, private := range []string{"a@example.com", "opaque1$", "00112233445566aa"} {
			if strings.Contains(logs.String(), private) {
				t.Fatalf("the %s start: the log holds %q", start, private)
			}
		}
	}
}

// A database that is broken in ever more places: the start and the command say
// what failed, and the command reports nothing it did not do.
func TestSignInKeysInABrokenDatabaseSurface(t *testing.T) {
	dbPath := migratedForServe(t)
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = raw.Close() }()
	breakWith := func(statement string) {
		t.Helper()
		if _, err := raw.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	replace := func() error {
		t.Helper()
		var out bytes.Buffer
		err := runReplaceSignInKeys(config.Config{DBPath: dbPath}, []string{"-confirm", "-delete-lost"}, &out)
		if err != nil && out.Len() != 0 {
			t.Fatalf("a failed command reported %q", out.String())
		}
		return err
	}
	surfaces := func(err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q", err, want)
		}
	}

	breakWith(`INSERT INTO opaque_server_keys (seq, key_id, sealed, keys) VALUES (1, 'damaged', 0, '?')`)
	err = run([]string{"serve"})
	surfaces(err, "sign_in_keys_damaged")
	surfaces(err, "restore the database from a backup")
	if err := replace(); err != nil {
		t.Fatalf("a damaged set cannot be replaced: %v", err)
	}
	startSignInKeys(t, dbPath, nil)

	breakWith(`DROP TABLE opaque_server_keys`)
	surfaces(run([]string{"serve"}), "open sign-in keys: list opaque server keys")
	surfaces(replace(), "replace sign-in keys: list opaque server keys")

	breakWith(`DROP TABLE schema_migrations`)
	breakWith(`CREATE TABLE schema_migrations (applied_at TEXT NOT NULL)`)
	surfaces(replace(), "check schema")
}

func TestReplaceSignInKeysRefusesWhatItCannotDoSafely(t *testing.T) {
	good := config.Config{DBPath: filepath.Join(t.TempDir(), "community.sqlite")}
	var out bytes.Buffer
	if err := runReplaceSignInKeys(good, nil, &out); err == nil || err.Error() != errSchemaNotCurrent.Error() {
		t.Fatalf("a database without the schema: got %v", err)
	}
	if err := runMigrate(good); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for name, tc := range map[string]struct {
		cfg  config.Config
		args []string
		want string
	}{
		"a word in place of the flag": {good, []string{"confirm"}, "-confirm"},
		"an unknown flag":             {good, []string{"-force"}, "-force"},
		"no database":                 {config.Config{DBPath: blockedDBPath(t)}, []string{"-confirm"}, "open database"},
		"a weak field key":            {config.Config{DBPath: good.DBPath, FieldEncryptionKey: fieldKeyWithDistinctBytes(15)}, []string{"-confirm"}, "too weak"},
	} {
		if err := runReplaceSignInKeys(tc.cfg, tc.args, &out); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	if out.Len() != 0 {
		t.Fatalf("a refused command reported %q", out.String())
	}
}
