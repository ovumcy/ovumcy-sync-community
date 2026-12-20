package db

import (
	"context"
	"strings"
	"testing"
)

// TestMigration0018KeepsOneHeartbeatRow pins the shape of the retention
// sweep's heartbeat table: it starts empty (the first sweep ever sees no
// heartbeat), holds at most the single id = 1 row, and is not an account
// child table.
func TestMigration0018KeepsOneHeartbeatRow(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	var rows int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM inactive_sweep_heartbeat`).Scan(&rows); err != nil {
		t.Fatalf("count heartbeat rows: %v", err)
	}
	if rows != 0 {
		t.Fatalf("heartbeat rows after migrating = %d, want 0", rows)
	}

	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO inactive_sweep_heartbeat (id, seen_at) VALUES (1, '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert the heartbeat row: %v", err)
	}
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO inactive_sweep_heartbeat (id, seen_at) VALUES (2, '2026-01-01T00:00:00Z')`); err == nil || !strings.Contains(err.Error(), "CHECK") {
		t.Fatalf("second heartbeat row = %v, want a CHECK constraint refusal", err)
	}
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO inactive_sweep_heartbeat (id, seen_at) VALUES (1, '2026-01-02T00:00:00Z')`); err == nil {
		t.Fatal("a repeated id = 1 insert must be refused by the primary key")
	}

	for _, table := range accountChildTables {
		if table == "inactive_sweep_heartbeat" {
			t.Fatal("inactive_sweep_heartbeat belongs to no account and must stay out of accountChildTables")
		}
	}
}
