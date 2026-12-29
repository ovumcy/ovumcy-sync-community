package main

import (
	"bytes"
	"context"
	"encoding/hex"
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

func TestSignInKeysThatDoNotOpenStopTheStart(t *testing.T) {
	dbPath := migratedForServe(t)
	right, wrong := hex.EncodeToString(fieldKeyWithDistinctBytes(32)), hex.EncodeToString(fieldKeyWithDistinctBytes(31))
	logs := captureLog(t)

	t.Setenv("FIELD_ENCRYPTION_KEY", "")
	if err := run([]string{"serve"}); err == nil || strings.Contains(err.Error(), "sign_in_keys") {
		t.Fatalf("first start without the variable: got %v, want only the taken address", err)
	}
	if !strings.Contains(logs.String(), "WARNING: FIELD_ENCRYPTION_KEY is not set") {
		t.Fatalf("no warning about unencrypted keys in %q", logs.String())
	}
	logs.Reset()
	if err := run([]string{"serve"}); err == nil || !strings.Contains(logs.String(), "WARNING: FIELD_ENCRYPTION_KEY is not set") {
		t.Fatalf("the second start is silent about unencrypted keys: %v, %q", err, logs.String())
	}

	t.Setenv("FIELD_ENCRYPTION_KEY", right)
	logs.Reset()
	if err := run([]string{"serve"}); err == nil || strings.Contains(err.Error(), "sign_in_keys") || strings.Contains(logs.String(), "stored unencrypted") {
		t.Fatalf("start with the variable: %v, log %q", err, logs.String())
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
	t.Setenv("FIELD_ENCRYPTION_KEY", hex.EncodeToString(right))
	if err := run([]string{"serve"}); err == nil || strings.Contains(err.Error(), "sign_in_keys") {
		t.Fatalf("first start: %v", err)
	}

	for _, step := range []struct {
		name string
		key  []byte
		args []string
		want string
	}{
		{"report", wrong, nil, "sign_in_keys_opened=0\nsign_in_keys_lost=1\nsign_in_keys_replaced=false\nsign_in_keys_encrypted=true\n"},
		{"report again", right, nil, "sign_in_keys_opened=1\nsign_in_keys_lost=0\nsign_in_keys_replaced=false\nsign_in_keys_encrypted=true\n"},
		{"replace", wrong, []string{"-confirm"}, "sign_in_keys_opened=0\nsign_in_keys_lost=1\nsign_in_keys_replaced=true\nsign_in_keys_encrypted=true\n"},
		{"after it", wrong, nil, "sign_in_keys_opened=1\nsign_in_keys_lost=0\nsign_in_keys_replaced=false\nsign_in_keys_encrypted=true\n"},
		{"without the variable", nil, nil, "sign_in_keys_opened=0\nsign_in_keys_lost=1\nsign_in_keys_replaced=false\nsign_in_keys_encrypted=false\n"},
	} {
		var out bytes.Buffer
		if err := runReplaceSignInKeys(config.Config{DBPath: dbPath, FieldEncryptionKey: step.key}, step.args, &out); err != nil || out.String() != step.want {
			t.Fatalf("%s: got %q, %v; want %q", step.name, out.String(), err, step.want)
		}
	}

	t.Setenv("FIELD_ENCRYPTION_KEY", hex.EncodeToString(wrong))
	if err := run([]string{"replace-sign-in-keys"}); err != nil {
		t.Fatalf("through the command line: %v", err)
	}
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
