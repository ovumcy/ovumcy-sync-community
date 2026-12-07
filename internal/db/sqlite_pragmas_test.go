package db

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestConnectionPragmasSurviveConnectionRecycling pins that every connection
// the pool dials runs with foreign keys on, a busy timeout and WAL, not only
// the first one: SetConnMaxLifetime retires connections, and a pragma applied
// once by Exec would be lost on the replacement. The directory name carries a
// space, '%' and '#' so the DSN built from the path is exercised with the
// characters a configured DB_PATH may contain.
func TestConnectionPragmasSurviveConnectionRecycling(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "data dir %41 #1", "sync-community-test.db")

	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})

	ctx := context.Background()

	// cache_size is per-connection; a value only the first connection holds
	// proves the later reads ran on a freshly dialed one.
	if _, err := store.db.ExecContext(ctx, `PRAGMA cache_size = -1234;`); err != nil {
		t.Fatalf("mark first connection: %v", err)
	}

	store.db.SetConnMaxLifetime(time.Nanosecond)
	time.Sleep(time.Millisecond)

	var cacheSize int
	if err := store.db.QueryRowContext(ctx, `PRAGMA cache_size;`).Scan(&cacheSize); err != nil {
		t.Fatalf("read cache_size: %v", err)
	}
	if cacheSize == -1234 {
		t.Fatal("expected a recycled connection, still on the first one")
	}
	if closed := store.db.Stats().MaxLifetimeClosed; closed == 0 {
		t.Fatal("expected the pool to close a connection for exceeding its lifetime")
	}

	for _, tc := range []struct {
		pragma string
		want   string
	}{
		{pragma: "foreign_keys", want: "1"},
		{pragma: "busy_timeout", want: "5000"},
		{pragma: "journal_mode", want: "wal"},
		{pragma: "secure_delete", want: "1"},
	} {
		var got string
		if err := store.db.QueryRowContext(ctx, "PRAGMA "+tc.pragma+";").Scan(&got); err != nil { // #nosec G202 -- pragma names are test-table constants
			t.Fatalf("read %s: %v", tc.pragma, err)
		}
		if !strings.EqualFold(got, tc.want) {
			t.Fatalf("PRAGMA %s on a recycled connection = %q, want %q", tc.pragma, got, tc.want)
		}
	}
}

func TestOpenCreatesANewDatabaseFileOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	dbPath := filepath.Join(t.TempDir(), "fresh.sqlite")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.db.Exec(`CREATE TABLE wal_probe (x INTEGER);`); err != nil {
		t.Fatalf("write to open the WAL: %v", err)
	}

	for _, path := range []string{dbPath, dbPath + "-wal"} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("%s mode = %o, want 600", filepath.Base(path), mode)
		}
	}
}

func TestOpenCreatesANewDatabaseDirectoryOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	dataDir := filepath.Join(t.TempDir(), "data", "sync")
	store, err := Open(filepath.Join(dataDir, "fresh.sqlite"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	info, err := os.Stat(dataDir)
	if err != nil {
		t.Fatalf("stat db dir: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("%s is not a directory", dataDir)
	}
	if mode := info.Mode().Perm(); mode != 0o700 {
		t.Fatalf("db dir mode = %o, want 700", mode)
	}
}

func TestOpenTightensAnExisting0644Database(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	dbPath := filepath.Join(t.TempDir(), "legacy.sqlite")
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := os.WriteFile(path, nil, 0o644); err != nil { // #nosec G306 -- the legacy mode under test
			t.Fatalf("seed %s: %v", filepath.Base(path), err)
		}
		if err := os.Chmod(path, 0o644); err != nil { // #nosec G302 -- the legacy mode under test, past the umask
			t.Fatalf("chmod %s: %v", filepath.Base(path), err)
		}
	}
	if err := tightenDBFileModes(dbPath); err != nil {
		t.Fatalf("tighten: %v", err)
	}
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", filepath.Base(path), err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("%s mode = %o, want 600", filepath.Base(path), mode)
		}
	}

	// Through Open, from a real 0644 database with no sidecars.
	openPath := filepath.Join(t.TempDir(), "legacy-open.sqlite")
	first, err := Open(openPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := os.Chmod(openPath, 0o644); err != nil { // #nosec G302 -- the legacy mode under test
		t.Fatalf("chmod: %v", err)
	}
	second, err := Open(openPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })
	info, err := os.Stat(openPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("reopened database mode = %o, want 600", mode)
	}
}

func TestOpenReportsAnUncreatableDatabaseFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "create db file") {
		t.Fatalf("expected a directory as DB path to fail creating the file, got %v", err)
	}
}

func TestOpenReportsAnUncreatableFileURIDatabase(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	uri := "file:" + filepath.ToSlash(filepath.Join(blocker, "x.sqlite")) + "?mode=rwc"
	if _, err := Open(uri); err == nil || !strings.Contains(err.Error(), "create db dir") {
		t.Fatalf("expected a file: URI under a regular file to fail creating its dir, got %v", err)
	}
}

func TestIsInMemoryPath(t *testing.T) {
	for path, want := range map[string]bool{
		":memory:":                           true,
		":memory:?cache=shared":              true,
		"file::memory:?cache=shared":         true,
		"file:sync?mode=memory":              true,
		"file:sync?cache=shared&mode=memory": true,
		"./data/sync.sqlite":                 false,
		"/data/mode=memory/sync.sqlite":      false,
		"file:/data/sync.sqlite?mode=rwc":    false,
	} {
		if got := isInMemoryPath(path); got != want {
			t.Errorf("isInMemoryPath(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestSQLiteDSNAppendsPragmasAfterAnExistingQuery(t *testing.T) {
	for _, tc := range []struct {
		path string
		want string
	}{
		{path: `C:\data dir\sync.sqlite`, want: `C:\data dir\sync.sqlite?` + connectionPragmas},
		{path: ":memory:", want: ":memory:?" + connectionPragmas},
		{path: "file:/data/sync.sqlite?mode=rwc", want: "file:/data/sync.sqlite?mode=rwc&" + connectionPragmas},
	} {
		if got := sqliteDSN(tc.path); got != tc.want {
			t.Fatalf("sqliteDSN(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

// TestOpenRefusesAPathThatSetsAForcedPragma pins that a path's query cannot
// carry a pragma connectionPragmas forces, in any spelling of the name.
func TestOpenRefusesAPathThatSetsAForcedPragma(t *testing.T) {
	dir := t.TempDir()
	for _, query := range []string{
		"_pragma=foreign_keys(0)",
		"_pragma=busy_timeout(0)",
		"mode=rwc&_pragma=journal_mode(DELETE)",
		"_pragma=secure_delete(0)",
		"_pragma=Foreign_Keys(0)",
		"_pragma=foreign_keys%3D0",
		"_pragma=%20busy_timeout(1)",
	} {
		dbPath := filepath.Join(dir, "sync.sqlite")
		store, err := Open(dbPath + "?" + query)
		if err == nil {
			_ = store.Close()
			t.Fatalf("Open(%q) succeeded, want a refusal", query)
		}
		if !strings.Contains(err.Error(), "pragma") {
			t.Fatalf("Open(%q) error = %v, want it to name the pragma", query, err)
		}
		if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
			t.Fatalf("Open(%q) created %s before refusing (stat err %v)", query, dbPath, statErr)
		}
	}

	store, err := Open(filepath.Join(dir, "other.sqlite") + "?_pragma=cache_size(-2000)")
	if err != nil {
		t.Fatalf("Open with a pragma the server does not force: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// TestOpenRefusesAPathThatSetsTxLock pins that a configured path cannot
// override connectionPragmas' _txlock=immediate: the driver reads the first
// _txlock in the DSN, which is the path's own.
func TestOpenRefusesAPathThatSetsTxLock(t *testing.T) {
	dir := t.TempDir()
	for _, query := range []string{"_txlock=deferred", "mode=rwc&_txlock=immediate", "_txlock="} {
		dbPath := filepath.Join(dir, "sync.sqlite")
		store, err := Open(dbPath + "?" + query)
		if err == nil {
			_ = store.Close()
			t.Fatalf("Open(%q) succeeded, want a refusal", query)
		}
		if !strings.Contains(err.Error(), "_txlock") {
			t.Fatalf("Open(%q) error = %v, want it to name _txlock", query, err)
		}
		if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
			t.Fatalf("Open(%q) created %s before refusing (stat err %v)", query, dbPath, statErr)
		}
	}

	store, err := Open(filepath.Join(dir, "plain.sqlite") + "?mode=rwc")
	if err != nil {
		t.Fatalf("Open with a query that leaves _txlock alone: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}
