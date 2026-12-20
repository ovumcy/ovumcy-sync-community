package db

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

func instantText(at time.Time) string { return at.UTC().Format(time.RFC3339Nano) }

func readHeartbeat(t *testing.T, store *Store) string {
	t.Helper()
	var seen string
	if err := store.db.QueryRowContext(context.Background(),
		`SELECT seen_at FROM inactive_sweep_heartbeat WHERE id = 1`).Scan(&seen); err != nil {
		t.Fatalf("read heartbeat: %v", err)
	}
	return seen
}

// TestCreditInactiveSweepGapRestartsTheClockOnlyAfterAGap walks the heartbeat
// through every case: no heartbeat, a run inside the gap, a run past it, a
// clock that stepped back inside and beyond the gap, and an unreadable
// heartbeat. A credit restarts only idle self-hosted accounts; a managed one
// and one active after the run's instant stay as they were.
func TestCreditInactiveSweepGapRestartsTheClockOnlyAfterAGap(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	old := t0.Add(-200 * 24 * time.Hour)

	seedRetentionAccount(t, store, "idle", "self_hosted", old)
	seedRetentionAccount(t, store, "managed-idle", "managed", old)
	seedRetentionAccount(t, store, "ahead", "self_hosted", old)
	ahead := instantText(t0.Add(time.Hour))
	if _, err := store.db.ExecContext(ctx, `UPDATE accounts SET last_active_at = ? WHERE id = 'ahead'`, ahead); err != nil {
		t.Fatalf("set ahead: %v", err)
	}
	if _, err := store.CreateAccount(ctx, models.Account{
		ID: "never-used", Login: "never-used@example.com", PasswordHash: "hash", Mode: "self_hosted", CreatedAt: old,
	}); err != nil {
		t.Fatalf("create never-used: %v", err)
	}

	step := func(label string, now time.Time, want bool) {
		t.Helper()
		got, err := store.CreditInactiveSweepGap(ctx, now)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if got != want {
			t.Fatalf("%s: credited = %v, want %v", label, got, want)
		}
		if seen := readHeartbeat(t, store); seen != instantText(now) {
			t.Fatalf("%s: heartbeat = %q, want %q", label, seen, instantText(now))
		}
	}

	step("first run ever", t0, true)
	for id, want := range map[string]string{
		"idle":         instantText(t0),
		"never-used":   instantText(t0),
		"managed-idle": instantText(old),
		"ahead":        ahead,
	} {
		if got := readLastActive(t, store, id); got != want {
			t.Fatalf("after the first run %s last_active_at = %q, want %q", id, got, want)
		}
	}

	t1 := t0.Add(71 * time.Hour)
	step("run inside the gap", t1, false)
	if got := readLastActive(t, store, "idle"); got != instantText(t0) {
		t.Fatalf("a run inside the gap moved last_active_at to %q", got)
	}

	t2 := t1.Add(73 * time.Hour)
	step("run past the gap", t2, true)
	if got := readLastActive(t, store, "idle"); got != instantText(t2) {
		t.Fatalf("idle last_active_at after the gap = %q, want %q", got, instantText(t2))
	}
	if got := readLastActive(t, store, "managed-idle"); got != instantText(old) {
		t.Fatalf("a managed account was credited: %q", got)
	}

	step("clock stepped back inside the gap", t2.Add(-time.Hour), false)

	t3 := t2.Add(-10 * 24 * time.Hour)
	step("clock stepped back past the gap", t3, true)
	if got := readLastActive(t, store, "idle"); got != instantText(t2) {
		t.Fatalf("a credit moved an account's activity backwards to %q", got)
	}

	if _, err := store.db.ExecContext(ctx, `UPDATE inactive_sweep_heartbeat SET seen_at = 'not an instant'`); err != nil {
		t.Fatalf("corrupt heartbeat: %v", err)
	}
	step("unreadable heartbeat", t3.Add(time.Hour), true)
}

// TestCreditInactiveSweepGapSurfacesStoreErrors covers each statement of the
// credit transaction on a store that cannot run it.
func TestCreditInactiveSweepGapSurfacesStoreErrors(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	t.Run("closed store", func(t *testing.T) {
		store, _ := newFileBackedTestStore(t)
		_ = store.Close()
		if _, err := store.CreditInactiveSweepGap(ctx, now); err == nil || !strings.Contains(err.Error(), "begin credit inactive sweep gap") {
			t.Fatalf("closed store = %v, want a begin error", err)
		}
	})

	t.Run("heartbeat table missing", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		dropTable(t, dbPath, "inactive_sweep_heartbeat")
		if _, err := store.CreditInactiveSweepGap(ctx, now); err == nil || !strings.Contains(err.Error(), "read inactive sweep heartbeat") {
			t.Fatalf("missing heartbeat table = %v, want a read error", err)
		}
	})

	t.Run("accounts column missing", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		dropColumnRaw(t, dbPath, "accounts", "last_active_at")
		if _, err := store.CreditInactiveSweepGap(ctx, now); err == nil || !strings.Contains(err.Error(), "credit inactive sweep gap") {
			t.Fatalf("missing column = %v, want a credit error", err)
		}
		var rows int
		if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM inactive_sweep_heartbeat`).Scan(&rows); err != nil || rows != 0 {
			t.Fatalf("a failed credit left %d heartbeat rows (err %v), want 0", rows, err)
		}
	})

	t.Run("heartbeat write refused", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		seedRetentionAccount(t, store, "idle", "self_hosted", now.Add(-200*24*time.Hour))
		raw, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		defer func() { _ = raw.Close() }()
		if _, err := raw.Exec(`CREATE TRIGGER fail_heartbeat_insert BEFORE INSERT ON inactive_sweep_heartbeat BEGIN SELECT RAISE(ABORT, 'injected heartbeat failure'); END`); err != nil {
			t.Fatalf("create trigger: %v", err)
		}
		if _, err := store.CreditInactiveSweepGap(ctx, now); err == nil || !strings.Contains(err.Error(), "store inactive sweep heartbeat") {
			t.Fatalf("refused heartbeat write = %v, want a store error", err)
		}
		if got := readLastActive(t, store, "idle"); got == instantText(now) {
			t.Fatalf("a failed heartbeat write left the credit committed (%q)", got)
		}
	})
}
