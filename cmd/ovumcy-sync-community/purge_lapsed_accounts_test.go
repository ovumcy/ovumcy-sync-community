package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/config"
	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

const testLapsedAccountGracePeriod = 60 * 24 * time.Hour

// testConfigForDBPath returns a Config pointed at dbPath with the same
// defaults config.Load would produce, so runPurgeLapsedAccounts sees a
// realistic configuration the way main()'s run() dispatch hands it one
// (config is loaded once in run(), before the command switch — unlike the
// ovumcy-managed peer's gc-guest-accounts subcommand, which loads its own
// config internally).
func testConfigForDBPath(dbPath string) config.Config {
	return config.Config{
		BindAddr:                 ":8080",
		DBPath:                   dbPath,
		SessionTTL:               24 * time.Hour,
		MaxDevices:               5,
		MaxBlobBytes:             16 << 20,
		AuthRateLimitCount:       10,
		AuthRateLimitWindow:      time.Minute,
		SyncRateLimitCount:       10,
		SyncRateLimitWindow:      time.Minute,
		LapsedAccountGracePeriod: testLapsedAccountGracePeriod,
	}
}

// seedLapsedManagedAccount opens dbPath directly, provisions a managed
// account via the same bridge service the production binary wires, and
// records its lapse lapsedAgo in the past. Unlike the ovumcy-managed peer's
// guest-account seeding (which has to backdate revoked_at via a raw
// connection because RevokeGrant only ever stamps "now"), SetAccountLapsed
// takes an explicit timestamp directly, so no raw-connection backdating
// step is needed here.
func seedLapsedManagedAccount(t *testing.T, dbPath string, accountID string, lapsedAgo time.Duration) {
	t.Helper()
	ctx := context.Background()

	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("open seed store: %v", err)
	}
	if err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	authService := services.NewAuthService(store, time.Hour)
	bridgeService := services.NewManagedBridgeService(store, authService)
	authorizedAt := time.Now().UTC()
	if _, err := bridgeService.CreateManagedSessionAuthorizedAt(ctx, accountID, &authorizedAt); err != nil {
		t.Fatalf("create managed session for %s: %v", accountID, err)
	}
	if err := store.SetAccountLapsed(ctx, accountID, time.Now().UTC().Add(-lapsedAgo)); err != nil {
		t.Fatalf("lapse %s: %v", accountID, err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("close seed store: %v", err)
	}
}

// failingWriter is an io.Writer whose Write calls succeed up to failAfter
// times, then fail — used to deterministically exercise
// runPurgeLapsedAccounts's per-Fprintf error-propagation branches (the
// summary line vs. each deleted-account-id line), mirroring the
// ovumcy-managed peer's identically-named test double for gc-guest-accounts.
type failingWriter struct {
	failAfter int
	calls     int
}

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.calls >= w.failAfter {
		return 0, errors.New("simulated write failure")
	}
	w.calls++
	return len(p), nil
}

func TestRunPurgeLapsedAccountsRejectsUnknownFlag(t *testing.T) {
	cfg := testConfigForDBPath(filepath.Join(t.TempDir(), "unused.sqlite"))

	var buf bytes.Buffer
	err := runPurgeLapsedAccounts(cfg, []string{"-bogus-flag"}, &buf)
	if err == nil {
		t.Fatal("expected a flag-parse error for an unknown flag")
	}
	if buf.Len() != 0 {
		t.Fatalf("expected no output on a flag-parse failure, got %q", buf.String())
	}
}

func TestRunPurgeLapsedAccountsRejectsPositionalArgumentWithoutDeleting(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "positional.sqlite")
	const accountID = "purgeclipositional01"
	seedLapsedManagedAccount(t, dbPath, accountID, 90*24*time.Hour)
	cfg := testConfigForDBPath(dbPath)

	for _, args := range [][]string{{"dry-run"}, {"-limit=1", "dry-run"}, {"--", "-dry-run"}} {
		var buf bytes.Buffer
		err := runPurgeLapsedAccounts(cfg, args, &buf)
		if err == nil || !strings.Contains(err.Error(), "unexpected argument") {
			t.Fatalf("args %q: expected an unexpected-argument error, got %v", args, err)
		}
		if buf.Len() != 0 {
			t.Fatalf("args %q: expected no output, got %q", args, buf.String())
		}
	}

	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = store.Close() }()
	if _, err := store.FindAccountByID(context.Background(), accountID); err != nil {
		t.Fatalf("expected the lapsed account kept, got %v", err)
	}
}

func TestRunPurgeLapsedAccountsPropagatesDBOpenError(t *testing.T) {
	cfg := testConfigForDBPath(blockedDBPath(t))

	var buf bytes.Buffer
	err := runPurgeLapsedAccounts(cfg, nil, &buf)
	if err == nil || !strings.Contains(err.Error(), "open database") {
		t.Fatalf("expected an open-database error, got %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected no output on a db-open failure, got %q", buf.String())
	}
}

// migratedDBPath returns a fresh database path that `serve` has already
// brought to this build's schema, which the purge now requires.
func migratedDBPath(t *testing.T, name string) string {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), name)
	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := store.ApplyMigrations(context.Background()); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	return dbPath
}

func TestRunPurgeLapsedAccountsRefusesUnmigratedDatabase(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "fresh.sqlite")

	var buf bytes.Buffer
	err := runPurgeLapsedAccounts(testConfigForDBPath(dbPath), nil, &buf)
	if !errors.Is(err, errSchemaNotCurrent) {
		t.Fatalf("expected errSchemaNotCurrent on a fresh database, got %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected no output on refusal, got %q", buf.String())
	}

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = raw.Close() }()
	var tables int
	if err := raw.QueryRow(`SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'accounts'`).Scan(&tables); err != nil {
		t.Fatalf("inspect schema: %v", err)
	}
	if tables != 0 {
		t.Fatal("expected the purge to leave an unmigrated database unmigrated")
	}
}

// TestRunPurgeLapsedAccountsRefusesPendingMigrations marks only
// 0001_init.sql as applied: the remaining migrations are pending, and the
// purge must refuse rather than apply them.
func TestRunPurgeLapsedAccountsRefusesPendingMigrations(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "fake-applied.sqlite")

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES ('0001_init.sql', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed fake-applied row: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw connection: %v", err)
	}

	cfg := testConfigForDBPath(dbPath)

	var buf bytes.Buffer
	err = runPurgeLapsedAccounts(cfg, nil, &buf)
	if !errors.Is(err, errSchemaNotCurrent) {
		t.Fatalf("expected errSchemaNotCurrent, got %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected no output on refusal, got %q", buf.String())
	}

	raw, err = sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = raw.Close() }()
	var applied int
	if err := raw.QueryRow(`SELECT COUNT(1) FROM schema_migrations`).Scan(&applied); err != nil {
		t.Fatalf("count applied migrations: %v", err)
	}
	if applied != 1 {
		t.Fatalf("expected the purge to apply nothing, schema_migrations has %d rows", applied)
	}
}

// A schema_migrations table without a version column makes the schema check
// itself fail; the purge must surface that error and write nothing.
func TestRunPurgeLapsedAccountsSurfacesSchemaCheckError(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "broken-migrations.sqlite")

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (applied_at TEXT NOT NULL)`); err != nil {
		t.Fatalf("create broken schema_migrations: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw connection: %v", err)
	}

	var buf bytes.Buffer
	err = runPurgeLapsedAccounts(testConfigForDBPath(dbPath), nil, &buf)
	if err == nil || errors.Is(err, errSchemaNotCurrent) || !strings.Contains(err.Error(), "check schema") {
		t.Fatalf("expected the schema check error, got %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected no output on a setup failure, got %q", buf.String())
	}
}

func TestRunPurgeLapsedAccountsReportsZeroOnEmptyDatabase(t *testing.T) {
	cfg := testConfigForDBPath(migratedDBPath(t, "empty.sqlite"))

	var buf bytes.Buffer
	if err := runPurgeLapsedAccounts(cfg, nil, &buf); err != nil {
		t.Fatalf("runPurgeLapsedAccounts returned error: %v", err)
	}

	want := "lapsed_account_sweep_dry_run=false\nlapsed_account_sweep_examined=0\nlapsed_account_sweep_deleted=0\n"
	if got := buf.String(); got != want {
		t.Fatalf("output mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestRunPurgeLapsedAccountsDryRunFlag(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "dry-run.sqlite")
	const accountID = "purgecliaccount01"
	seedLapsedManagedAccount(t, dbPath, accountID, 90*24*time.Hour)

	cfg := testConfigForDBPath(dbPath)

	var buf bytes.Buffer
	if err := runPurgeLapsedAccounts(cfg, []string{"-dry-run"}, &buf); err != nil {
		t.Fatalf("runPurgeLapsedAccounts returned error: %v", err)
	}

	want := "lapsed_account_sweep_dry_run=true\nlapsed_account_sweep_examined=1\nlapsed_account_sweep_deleted=0\n"
	if got := buf.String(); got != want {
		t.Fatalf("output mismatch:\n got: %q\nwant: %q", got, want)
	}

	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = store.Close() }()
	if _, err := store.FindAccountByID(context.Background(), accountID); err != nil {
		t.Fatalf("expected the account to survive dry-run, got %v", err)
	}
}

func TestRunPurgeLapsedAccountsDeletesEligibleAccountEndToEnd(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "delete-e2e.sqlite")
	const accountID = "purgecliaccount01"
	seedLapsedManagedAccount(t, dbPath, accountID, 90*24*time.Hour)

	cfg := testConfigForDBPath(dbPath)

	var buf bytes.Buffer
	if err := runPurgeLapsedAccounts(cfg, nil, &buf); err != nil {
		t.Fatalf("runPurgeLapsedAccounts returned error: %v", err)
	}

	want := "lapsed_account_sweep_dry_run=false\nlapsed_account_sweep_examined=1\nlapsed_account_sweep_deleted=1\n" +
		"lapsed_account_sweep_deleted_account_id=" + accountID + "\n"
	if got := buf.String(); got != want {
		t.Fatalf("output mismatch:\n got: %q\nwant: %q", got, want)
	}

	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = store.Close() }()
	if _, err := store.FindAccountByID(context.Background(), accountID); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("expected the account gone, got %v", err)
	}
}

// TestRunPurgeLapsedAccountsLimitFlagIsTheBatchSize pins -limit as the page
// size: -limit=1 (raised to services.MinLapsedAccountSweepPage) still lets one
// run erase both eligible accounts.
func TestRunPurgeLapsedAccountsLimitFlagIsTheBatchSize(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "limit.sqlite")
	seedLapsedManagedAccount(t, dbPath, "purgeclilimit0001", 90*24*time.Hour)
	seedLapsedManagedAccount(t, dbPath, "purgeclilimit0002", 91*24*time.Hour)

	cfg := testConfigForDBPath(dbPath)

	var buf bytes.Buffer
	if err := runPurgeLapsedAccounts(cfg, []string{"-limit=1"}, &buf); err != nil {
		t.Fatalf("runPurgeLapsedAccounts returned error: %v", err)
	}

	for _, want := range []string{
		"lapsed_account_sweep_examined=2\n",
		"lapsed_account_sweep_deleted=2\n",
		"lapsed_account_sweep_deleted_account_id=purgeclilimit0001\n",
		"lapsed_account_sweep_deleted_account_id=purgeclilimit0002\n",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("expected -limit=1 to drain both accounts (%q), got %q", want, buf.String())
		}
	}
}

// TestRunPurgeLapsedAccountsMaxDeletesFlagCapsTheRun pins -max-deletes as the
// per-run brake: with a cap of 1 over two eligible accounts only the first is
// erased and the report says the run was capped; the configured default
// applies when the flag is omitted, an explicit 0 lifts it, and a negative
// value is refused before the database is opened.
func TestRunPurgeLapsedAccountsMaxDeletesFlagCapsTheRun(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "maxdeletes.sqlite")
	seedLapsedManagedAccount(t, dbPath, "purgeclicap000001", 90*24*time.Hour)
	seedLapsedManagedAccount(t, dbPath, "purgeclicap000002", 91*24*time.Hour)
	seedLapsedManagedAccount(t, dbPath, "purgeclicap000003", 92*24*time.Hour)

	cfg := testConfigForDBPath(dbPath)

	var buf bytes.Buffer
	if err := runPurgeLapsedAccounts(cfg, []string{"-max-deletes=1"}, &buf); err != nil {
		t.Fatalf("runPurgeLapsedAccounts returned error: %v", err)
	}
	for _, want := range []string{
		"lapsed_account_sweep_deleted=1\n",
		"lapsed_account_sweep_capped=true\n",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("expected the capped run to report %q, got %q", want, buf.String())
		}
	}

	cfg.LapsedAccountSweepMaxDeletes = 1
	buf.Reset()
	if err := runPurgeLapsedAccounts(cfg, nil, &buf); err != nil {
		t.Fatalf("runPurgeLapsedAccounts returned error: %v", err)
	}
	if !strings.Contains(buf.String(), "lapsed_account_sweep_deleted=1\n") ||
		!strings.Contains(buf.String(), "lapsed_account_sweep_capped=true\n") {
		t.Fatalf("expected the configured cap to apply without the flag, got %q", buf.String())
	}

	buf.Reset()
	if err := runPurgeLapsedAccounts(cfg, []string{"-max-deletes=0"}, &buf); err != nil {
		t.Fatalf("runPurgeLapsedAccounts returned error: %v", err)
	}
	if !strings.Contains(buf.String(), "lapsed_account_sweep_deleted=1\n") ||
		strings.Contains(buf.String(), "lapsed_account_sweep_capped") {
		t.Fatalf("expected an explicit 0 to drain the last account uncapped, got %q", buf.String())
	}

	if err := runPurgeLapsedAccounts(cfg, []string{"-max-deletes=-1"}, &buf); err == nil {
		t.Fatal("expected a negative -max-deletes to be refused")
	}
}

// TestRunPurgeLapsedAccountsReportsPartialProgressOnRunError proves the
// "print progress before the error" convention (mirroring
// runReminderSweepLoop / gc-guest-accounts in the ovumcy-managed peer):
// dropping the sessions table after seeding makes the eligible account's
// delete fail, but the summary is still written and the process-level error
// still propagates.
func TestRunPurgeLapsedAccountsReportsPartialProgressOnRunError(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "run-error.sqlite")
	const accountID = "purgecliaccount01"
	seedLapsedManagedAccount(t, dbPath, accountID, 90*24*time.Hour)

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	if _, err := raw.Exec(`DROP TABLE sessions`); err != nil {
		t.Fatalf("drop sessions table: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw connection: %v", err)
	}

	cfg := testConfigForDBPath(dbPath)

	var buf bytes.Buffer
	err = runPurgeLapsedAccounts(cfg, nil, &buf)
	if err == nil {
		t.Fatal("expected a run error when a child table is missing")
	}

	want := "lapsed_account_sweep_dry_run=false\nlapsed_account_sweep_examined=1\nlapsed_account_sweep_deleted=0\n"
	if got := buf.String(); got != want {
		t.Fatalf("expected partial progress to be reported before the error:\n got: %q\nwant: %q", got, want)
	}
}

func TestRunPurgeLapsedAccountsPropagatesSummaryWriteError(t *testing.T) {
	cfg := testConfigForDBPath(migratedDBPath(t, "write-fail-summary.sqlite"))

	writer := &failingWriter{failAfter: 0}
	if err := runPurgeLapsedAccounts(cfg, nil, writer); err == nil || errors.Is(err, errSchemaNotCurrent) {
		t.Fatalf("expected a write error from the summary line, got %v", err)
	}
}

func TestRunPurgeLapsedAccountsPropagatesCappedLineWriteError(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "write-fail-capped.sqlite")
	seedLapsedManagedAccount(t, dbPath, "purgeclicapwr0001", 90*24*time.Hour)
	seedLapsedManagedAccount(t, dbPath, "purgeclicapwr0002", 91*24*time.Hour)
	cfg := testConfigForDBPath(dbPath)

	// The summary line and the one deleted-id line succeed; the capped line fails.
	writer := &failingWriter{failAfter: 2}
	if err := runPurgeLapsedAccounts(cfg, []string{"-max-deletes=1"}, writer); err == nil {
		t.Fatal("expected a write error from the capped line")
	}
}

func TestRunPurgeLapsedAccountsPropagatesDeletedIDWriteError(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "write-fail-id.sqlite")
	seedLapsedManagedAccount(t, dbPath, "purgecliaccount01", 90*24*time.Hour)
	cfg := testConfigForDBPath(dbPath)

	writer := &failingWriter{failAfter: 1}
	if err := runPurgeLapsedAccounts(cfg, nil, writer); err == nil {
		t.Fatal("expected a write error from the deleted-account-id line")
	}
}
