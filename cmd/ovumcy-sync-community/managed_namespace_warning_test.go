package main

import (
	"bytes"
	"context"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(log.Default().Writer()) })
	return &buf
}

func TestWarnReservedNamespaceAccountsLogsACountNeverTheLogin(t *testing.T) {
	store, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	if err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	buf := captureLog(t)
	warnReservedNamespaceAccounts(ctx, store)
	if buf.Len() != 0 {
		t.Fatalf("no such rows must log nothing, got %q", buf.String())
	}

	if _, err := store.CreateAccount(ctx, models.Account{
		ID: "squatter1", Login: "managed:squatter1", PasswordHash: "x",
		RecoveryCodeHash: "y", Mode: "self_hosted", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	warnReservedNamespaceAccounts(ctx, store)
	out := buf.String()
	if !strings.Contains(out, "1 self-hosted account(s)") {
		t.Fatalf("expected the count warning, got %q", out)
	}
	if strings.Contains(out, "squatter1") {
		t.Fatalf("the warning must never carry the login, got %q", out)
	}

	buf.Reset()
	_ = store.Close()
	warnReservedNamespaceAccounts(ctx, store)
	if buf.Len() != 0 {
		t.Fatalf("a failed count must log nothing, got %q", buf.String())
	}
}
