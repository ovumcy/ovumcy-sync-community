package db

import (
	"context"
	"slices"
	"testing"
)

// Migration 0018 creates pending_password_resets with the columns the delayed
// reset reads, keyed by account and cascading with the account row.
func TestMigration0018CreatesPendingPasswordResets(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	rows, err := store.db.QueryContext(ctx, `SELECT name, pk FROM pragma_table_info('pending_password_resets') ORDER BY cid`)
	if err != nil {
		t.Fatalf("table info: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var columns []string
	primary := ""
	for rows.Next() {
		var name string
		var pk int
		if err := rows.Scan(&name, &pk); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		columns = append(columns, name)
		if pk == 1 {
			primary = name
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("columns: %v", err)
	}
	want := []string{"account_id", "new_password_hash", "new_recovery_code_hash", "posture_digest", "requested_at", "effective_at"}
	if !slices.Equal(columns, want) {
		t.Fatalf("columns = %v, want %v", columns, want)
	}
	if primary != "account_id" {
		t.Fatalf("primary key = %q, want account_id", primary)
	}

	var parent, onDelete string
	if err := store.db.QueryRowContext(
		ctx,
		`SELECT "table", on_delete FROM pragma_foreign_key_list('pending_password_resets')`,
	).Scan(&parent, &onDelete); err != nil {
		t.Fatalf("foreign key: %v", err)
	}
	if parent != "accounts" || onDelete != "CASCADE" {
		t.Fatalf("foreign key = %s ON DELETE %s, want accounts ON DELETE CASCADE", parent, onDelete)
	}
}
