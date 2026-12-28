package db

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// seedRetentionAccount creates a self-hosted (or managed) account whose
// created_at and last_active_at are both at, with no other rows.
func seedRetentionAccount(t *testing.T, store *Store, id, mode string, at time.Time) {
	t.Helper()
	ctx := context.Background()
	if _, err := store.CreateAccount(ctx, models.Account{
		ID:           id,
		Login:        id + "@example.com",
		PasswordHash: "hash",
		Mode:         mode,
		CreatedAt:    at,
	}); err != nil {
		t.Fatalf("create account %s: %v", id, err)
	}
	if _, err := store.db.ExecContext(ctx,
		`UPDATE accounts SET last_active_at = ? WHERE id = ?`, at.UTC().Format(time.RFC3339Nano), id); err != nil {
		t.Fatalf("set last_active_at for %s: %v", id, err)
	}
}

// dropColumnRaw drops one unindexed column through a second connection, like
// dropTable, so exactly the statements that name it fail.
func dropColumnRaw(t *testing.T, dbPath, table, column string) {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := raw.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
		t.Fatalf("configure raw sqlite: %v", err)
	}
	if _, err := raw.Exec("ALTER TABLE " + table + " DROP COLUMN " + column); err != nil { // #nosec G202 -- test-fixture constants, never user input
		t.Fatalf("drop column %s.%s: %v", table, column, err)
	}
}

func readLastActive(t *testing.T, store *Store, id string) string {
	t.Helper()
	var value string
	if err := store.db.QueryRowContext(context.Background(),
		`SELECT COALESCE(last_active_at, '') FROM accounts WHERE id = ?`, id).Scan(&value); err != nil {
		t.Fatalf("read last_active_at for %s: %v", id, err)
	}
	return value
}

// TestInactiveSweepListsOnlyIdleSelfHostedAccounts seeds one idle account and
// one bystander per reason an account must be kept, and asserts the listing
// returns the idle one alone.
func TestInactiveSweepListsOnlyIdleSelfHostedAccounts(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.Add(-100 * 24 * time.Hour)
	cutoff := now.Add(-90 * 24 * time.Hour)

	seedRetentionAccount(t, store, "idle", "self_hosted", old)
	seedRetentionAccount(t, store, "recent-activity", "self_hosted", old)
	if _, err := store.db.ExecContext(ctx,
		`UPDATE accounts SET last_active_at = ? WHERE id = 'recent-activity'`, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("mark recent activity: %v", err)
	}
	seedRetentionAccount(t, store, "managed-idle", "managed", old)
	seedRetentionAccount(t, store, "unreadable-activity", "self_hosted", old)
	if _, err := store.db.ExecContext(ctx,
		`UPDATE accounts SET last_active_at = 'not-a-timestamp' WHERE id = 'unreadable-activity'`); err != nil {
		t.Fatalf("corrupt last_active_at: %v", err)
	}

	seedRetentionAccount(t, store, "recent-session", "self_hosted", old)
	if _, err := store.CreateSession(ctx, models.Session{
		ID: "recent-session-s", AccountID: "recent-session", TokenHash: "recent-session-h",
		CreatedAt: old, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	seedRetentionAccount(t, store, "recent-device", "self_hosted", old)
	if _, err := upsertDevice(ctx, store.db, models.Device{
		DeviceID: "d", AccountID: "recent-device", DeviceLabel: "Phone", CreatedAt: old, LastSeenAt: now,
	}, 5); err != nil {
		t.Fatalf("create device: %v", err)
	}
	seedRetentionAccount(t, store, "recent-blob", "self_hosted", old)
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO encrypted_blobs (account_id, schema_version, generation, checksum_sha256, ciphertext, ciphertext_size, created_at, updated_at)
		 VALUES ('recent-blob', 1, 1, ?, x'00', 1, ?, ?)`,
		strings.Repeat("a", 64), old.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("create blob: %v", err)
	}
	seedRetentionAccount(t, store, "recent-package", "self_hosted", old)
	if _, err := store.UpsertRecoveryKeyPackage(ctx, models.RecoveryKeyPackage{
		AccountID: "recent-package", Algorithm: "xchacha20poly1305", KDF: "bip39_seed_hkdf_sha256",
		MnemonicWordCount: 12, WrapNonceHex: strings.Repeat("b", 48), WrappedMasterKeyHex: strings.Repeat("c", 96),
		PhraseFingerprintHex: strings.Repeat("d", 16), UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create recovery package: %v", err)
	}

	ids, err := store.ListInactiveSelfHostedAccountIDs(ctx, cutoff, "", 0)
	if err != nil {
		t.Fatalf("list inactive: %v", err)
	}
	if !slices.Equal(ids, []string{"idle"}) {
		t.Fatalf("inactive accounts = %v, want [idle]", ids)
	}

	for _, kept := range []string{"recent-activity", "managed-idle", "unreadable-activity", "recent-session", "recent-device", "recent-blob", "recent-package"} {
		if err := store.DeleteInactiveSelfHostedAccount(ctx, kept, cutoff); !errors.Is(err, ErrNotFound) {
			t.Fatalf("delete %s: got %v, want ErrNotFound", kept, err)
		}
		if _, err := store.FindAccountByID(ctx, kept); err != nil {
			t.Fatalf("%s was erased: %v", kept, err)
		}
	}
	if err := store.DeleteInactiveSelfHostedAccount(ctx, "idle", cutoff); err != nil {
		t.Fatalf("delete idle: %v", err)
	}
	if _, err := store.FindAccountByID(ctx, "idle"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("idle account still present: %v", err)
	}
	if err := store.DeleteInactiveSelfHostedAccount(ctx, "idle", cutoff); !errors.Is(err, ErrNotFound) {
		t.Fatalf("repeat delete: got %v, want ErrNotFound", err)
	}
}

// TestInactiveSweepFallsBackToCreatedAt covers an account with no recorded
// activity yet: it is judged by created_at.
func TestInactiveSweepFallsBackToCreatedAt(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for id, created := range map[string]time.Time{"old": now.Add(-100 * 24 * time.Hour), "new": now} {
		if _, err := store.CreateAccount(ctx, models.Account{ID: id, Login: id + "@example.com", PasswordHash: "hash", Mode: "self_hosted", CreatedAt: created}); err != nil {
			t.Fatalf("create %s: %v", id, err)
		}
	}
	ids, err := store.ListInactiveSelfHostedAccountIDs(ctx, now.Add(-90*24*time.Hour), "", 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if !slices.Equal(ids, []string{"old"}) {
		t.Fatalf("inactive = %v, want [old]", ids)
	}
}

// TestInactiveSweepPagesById checks the keyset: a page of one starting after
// the previous id walks every candidate exactly once.
func TestInactiveSweepPagesById(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	old := time.Now().UTC().Add(-100 * 24 * time.Hour)
	for _, id := range []string{"c", "a", "b"} {
		seedRetentionAccount(t, store, id, "self_hosted", old)
	}
	cutoff := time.Now().UTC().Add(-90 * 24 * time.Hour)
	var seen []string
	after := ""
	for range 4 {
		page, err := store.ListInactiveSelfHostedAccountIDs(ctx, cutoff, after, 1)
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		if len(page) == 0 {
			break
		}
		seen = append(seen, page...)
		after = page[len(page)-1]
	}
	if !slices.Equal(seen, []string{"a", "b", "c"}) {
		t.Fatalf("paged ids = %v, want [a b c]", seen)
	}
}

// TestInactiveEraseRechecksUseAfterListing is the race the in-transaction
// re-check exists for: a session used between the listing and the erase
// keeps the account and every row it owns.
func TestInactiveEraseRechecksUseAfterListing(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.Add(-100 * 24 * time.Hour)
	cutoff := now.Add(-90 * 24 * time.Hour)
	seedRetentionAccount(t, store, "returning", "self_hosted", old)
	if _, err := store.CreateSession(ctx, models.Session{
		ID: "s", AccountID: "returning", TokenHash: "h", CreatedAt: old, LastSeenAt: old, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}

	ids, err := store.ListInactiveSelfHostedAccountIDs(ctx, cutoff, "", 0)
	if err != nil || !slices.Equal(ids, []string{"returning"}) {
		t.Fatalf("list = %v, %v; want [returning]", ids, err)
	}
	if err := store.TouchSession(ctx, "s", now); err != nil {
		t.Fatalf("touch: %v", err)
	}
	if err := store.DeleteInactiveSelfHostedAccount(ctx, "returning", cutoff); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete after use: got %v, want ErrNotFound", err)
	}
	if got := countAccountRows(t, store, "sessions", "returning"); got != 1 {
		t.Fatalf("sessions after refused erase = %d, want 1", got)
	}
}

// TestTouchSessionRecordsAccountActivity pins the activity write: the first
// touch records the instant, a touch within the hour leaves it, a later one
// moves it, and an earlier one never moves it back.
func TestTouchSessionRecordsAccountActivity(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if _, err := store.CreateAccount(ctx, models.Account{ID: "acct", Login: "acct@example.com", PasswordHash: "hash", CreatedAt: base}); err != nil {
		t.Fatalf("create account: %v", err)
	}
	if _, err := store.CreateSession(ctx, models.Session{
		ID: "s", AccountID: "acct", TokenHash: "h", CreatedAt: base, LastSeenAt: base, ExpiresAt: base.Add(240 * time.Hour),
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if got := readLastActive(t, store, "acct"); got != "" {
		t.Fatalf("last_active_at before any use = %q, want empty", got)
	}

	steps := []struct {
		at   time.Time
		want time.Time
	}{
		{base, base},
		{base.Add(30 * time.Minute), base},
		{base.Add(2 * time.Hour), base.Add(2 * time.Hour)},
		{base.Add(-48 * time.Hour), base.Add(2 * time.Hour)},
	}
	for i, step := range steps {
		if err := store.TouchSession(ctx, "s", step.at); err != nil {
			t.Fatalf("step %d touch: %v", i, err)
		}
		if got := readLastActive(t, store, "acct"); got != step.want.Format(time.RFC3339Nano) {
			t.Fatalf("step %d last_active_at = %q, want %q", i, got, step.want.Format(time.RFC3339Nano))
		}
	}
}

// TestSignInRecordsAccountActivity covers the mint path: a password sign-in
// records its instant on the account even if the session is never used.
func TestSignInRecordsAccountActivity(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC)
	if _, err := store.CreateAccount(ctx, models.Account{ID: "acct", Login: "acct@example.com", PasswordHash: "hash", CreatedAt: at.Add(-1000 * time.Hour)}); err != nil {
		t.Fatalf("create account: %v", err)
	}
	if err := store.CreateSessionForVerifiedPassword(ctx, models.Session{
		ID: "s", AccountID: "acct", TokenHash: "h", CreatedAt: at, LastSeenAt: at, ExpiresAt: at.Add(time.Hour),
	}, "hash", 5); err != nil {
		t.Fatalf("sign in: %v", err)
	}
	if got := readLastActive(t, store, "acct"); got != at.Format(time.RFC3339Nano) {
		t.Fatalf("last_active_at after sign-in = %q, want %q", got, at.Format(time.RFC3339Nano))
	}
}

// TestTouchSessionSurfacesAnAccountActivityFailure drops the column the
// activity write needs: the touch reports it instead of losing it silently.
func TestTouchSessionSurfacesAnAccountActivityFailure(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := store.CreateAccount(ctx, models.Account{ID: "acct", Login: "acct@example.com", PasswordHash: "hash", CreatedAt: now}); err != nil {
		t.Fatalf("create account: %v", err)
	}
	if _, err := store.CreateSession(ctx, models.Session{
		ID: "s", AccountID: "acct", TokenHash: "h", CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	dropColumnRaw(t, dbPath, "accounts", "last_active_at")

	err := store.TouchSession(ctx, "s", now)
	if err == nil || !strings.Contains(err.Error(), "touch account activity") {
		t.Fatalf("touch with no activity column = %v, want a touch account activity error", err)
	}
}

// TestInactiveSweepSurfacesStoreErrors covers the listing and the re-check on
// a store that cannot answer them.
func TestInactiveSweepSurfacesStoreErrors(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	ctx := context.Background()
	cutoff := time.Now().UTC()
	seedRetentionAccount(t, store, "acct", "self_hosted", cutoff.Add(-time.Hour))
	dropTable(t, dbPath, "devices")

	if _, err := store.ListInactiveSelfHostedAccountIDs(ctx, cutoff, "", 0); err == nil || !strings.Contains(err.Error(), "list inactive self-hosted account ids") {
		t.Fatalf("list with a missing table = %v, want a list error", err)
	}
	if err := store.DeleteInactiveSelfHostedAccount(ctx, "acct", cutoff); err == nil || !strings.Contains(err.Error(), "recheck inactive account") {
		t.Fatalf("delete with a missing table = %v, want a recheck error", err)
	}

	_ = store.Close()
	if err := store.DeleteInactiveSelfHostedAccount(ctx, "acct", cutoff); err == nil || !strings.Contains(err.Error(), "begin delete inactive account") {
		t.Fatalf("delete on a closed store = %v, want a begin error", err)
	}
}

// TestTouchAccountActivitySurfacesExecError covers the sign-in activity
// write's error branch: an execer that cannot run the update (a closed store)
// is reported as a touch account activity error, not swallowed.
func TestTouchAccountActivitySurfacesExecError(t *testing.T) {
	store, _ := newFileBackedTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	seedRetentionAccount(t, store, "acct", "self_hosted", now.Add(-2*time.Hour))
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	err := touchAccountActivity(ctx, store.db, "acct", now)
	if err == nil || !strings.Contains(err.Error(), "touch account activity") {
		t.Fatalf("touch on a closed store = %v, want a touch account activity error", err)
	}
}
