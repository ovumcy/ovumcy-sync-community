package db

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// TestMigration0017StartsExistingAccountsAtTheUpgradeInstant pins the shape
// of migration 0017: accounts gains a nullable last_active_at, and every
// account that predates it starts at the upgrade instant rather than at
// created_at, so the retention sweep never reads a long-lived account as
// inactive the moment the upgrade lands.
func TestMigration0017StartsExistingAccountsAtTheUpgradeInstant(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "pre-0017.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})

	if _, err := store.db.ExecContext(ctx,
		`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}
	for _, entry := range entries {
		version := entry.Name()
		if version >= "0017" {
			continue
		}
		body, err := migrationFiles.ReadFile("migrations/" + version)
		if err != nil {
			t.Fatalf("read %s: %v", version, err)
		}
		if _, err := store.db.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("apply %s: %v", version, err)
		}
		if _, err := store.db.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, applied_at) VALUES (?, CURRENT_TIMESTAMP)`, version); err != nil {
			t.Fatalf("record %s: %v", version, err)
		}
	}

	longAgo := time.Now().UTC().Add(-3 * 365 * 24 * time.Hour).Format(time.RFC3339Nano)
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO accounts (id, login, password_hash, created_at) VALUES ('old-account', 'old@example.com', 'hash', ?)`,
		longAgo); err != nil {
		t.Fatalf("seed pre-0017 account: %v", err)
	}

	before := time.Now().UTC()
	if err := applyMigrations(ctx, store.db); err != nil {
		t.Fatalf("apply 0017: %v", err)
	}

	var lastActive string
	if err := store.db.QueryRowContext(ctx,
		`SELECT last_active_at FROM accounts WHERE id = 'old-account'`).Scan(&lastActive); err != nil {
		t.Fatalf("read last_active_at: %v", err)
	}
	parsed, err := parseStoredTime(lastActive)
	if err != nil {
		t.Fatalf("last_active_at %q is not a stored instant: %v", lastActive, err)
	}
	if parsed.Before(before.Add(-time.Second)) || parsed.After(time.Now().UTC().Add(time.Second)) {
		t.Fatalf("last_active_at = %s, want the upgrade instant (around %s)", parsed, before)
	}

	var nullable int
	if err := store.db.QueryRowContext(ctx,
		`SELECT "notnull" FROM pragma_table_info('accounts') WHERE name = 'last_active_at'`).Scan(&nullable); err != nil {
		t.Fatalf("read last_active_at column info: %v", err)
	}
	if nullable != 0 {
		t.Fatal("last_active_at must stay nullable: an account created after 0017 has none until its first use")
	}
}
