package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestInsertManagedRecoveryKeyPackageIfAbsentIsAFirstPut: with no stored
// package the insert commits; a stored package with another body answers
// ErrRecoveryKeyConflict and keeps its row (updated_at included); the stored
// package re-sent is a no-op nil; a self-hosted or absent account answers
// ErrNotFound and stores nothing.
func TestInsertManagedRecoveryKeyPackageIfAbsentIsAFirstPut(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	createLapseTestAccount(t, store, "managed-account", "managed")
	createLapseTestAccount(t, store, "selfhosted-account", "self_hosted")

	first := testRecoveryKeyPackage("managed-account", strings.Repeat("c", 16))
	first.UpdatedAt = time.Now().UTC().Add(-time.Hour)
	if err := store.InsertManagedRecoveryKeyPackageIfAbsent(ctx, first); err != nil {
		t.Fatalf("expected the first put to commit, got %v", err)
	}

	other := testRecoveryKeyPackage("managed-account", strings.Repeat("d", 16))
	if err := store.InsertManagedRecoveryKeyPackageIfAbsent(ctx, other); !errors.Is(err, ErrRecoveryKeyConflict) {
		t.Fatalf("expected a conflict over a stored package, got %v", err)
	}
	retry := first
	retry.UpdatedAt = time.Now().UTC()
	if err := store.InsertManagedRecoveryKeyPackageIfAbsent(ctx, retry); err != nil {
		t.Fatalf("expected the committed first put's retry to succeed, got %v", err)
	}
	stored, err := store.GetRecoveryKeyPackage(ctx, "managed-account")
	if err != nil || stored.PhraseFingerprintHex != first.PhraseFingerprintHex || !stored.UpdatedAt.Equal(first.UpdatedAt) {
		t.Fatalf("expected the first row untouched, got %+v, %v", stored, err)
	}

	for _, id := range []string{"selfhosted-account", "absent-account"} {
		if err := store.InsertManagedRecoveryKeyPackageIfAbsent(ctx, testRecoveryKeyPackage(id, strings.Repeat("d", 16))); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound for %s, got %v", id, err)
		}
	}
	if _, err := store.GetRecoveryKeyPackage(ctx, "selfhosted-account"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected nothing stored for the self-hosted account, got %v", err)
	}
}

func TestInsertManagedRecoveryKeyPackageIfAbsentStoreFailures(t *testing.T) {
	ctx := context.Background()
	pkg := testRecoveryKeyPackage("managed-account", strings.Repeat("d", 16))

	closed := openTestStore(t)
	_ = closed.Close()
	if err := closed.InsertManagedRecoveryKeyPackageIfAbsent(ctx, pkg); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("expected a begin error on a closed store, got %v", err)
	}

	empty, emptyPath := newFileBackedTestStore(t)
	dropTable(t, emptyPath, "accounts")
	if err := empty.InsertManagedRecoveryKeyPackageIfAbsent(ctx, pkg); err == nil || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "find managed account") {
		t.Fatalf("expected the lookup error to surface, got %v", err)
	}

	store, dbPath := newFileBackedTestStore(t)
	createLapseTestAccount(t, store, "managed-account", "managed")
	dropTable(t, dbPath, "recovery_key_packages")
	if err := store.InsertManagedRecoveryKeyPackageIfAbsent(ctx, pkg); err == nil || !strings.Contains(err.Error(), "find identical") {
		t.Fatalf("expected the identical-package lookup error, got %v", err)
	}

	failing, failingPath := newFileBackedTestStore(t)
	createLapseTestAccount(t, failing, "managed-account", "managed")
	raw, err := sql.Open("sqlite", failingPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() {
		_ = raw.Close()
	}()
	if _, err := raw.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
		t.Fatalf("configure raw sqlite: %v", err)
	}
	if _, err := raw.Exec(`CREATE TRIGGER fail_recovery_insert BEFORE INSERT ON recovery_key_packages BEGIN SELECT RAISE(ABORT, 'injected recovery insert failure'); END`); err != nil {
		t.Fatalf("install recovery insert trigger: %v", err)
	}
	if err := failing.InsertManagedRecoveryKeyPackageIfAbsent(ctx, pkg); err == nil || errors.Is(err, ErrRecoveryKeyConflict) || !strings.Contains(err.Error(), "if absent") {
		t.Fatalf("expected the insert error, got %v", err)
	}
}
