package db

import (
	"context"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

func TestCountSelfHostedAccountsInManagedNamespace(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, account := range []models.Account{
		{ID: "squat1", Login: "managed:squat1", Mode: "self_hosted"},
		{ID: "squat2", Login: "Managed:squat2", Mode: "self_hosted"},
		{ID: "bridged1", Login: "managed:bridged1", Mode: "managed"},
		{ID: "plain1", Login: "owner@example.com", Mode: "self_hosted"},
		{ID: "plain2", Login: "x-managed:y", Mode: "self_hosted"},
	} {
		account.PasswordHash = "x"
		account.RecoveryCodeHash = "y"
		account.CreatedAt = now
		if _, err := store.CreateAccount(ctx, account); err != nil {
			t.Fatalf("create %s: %v", account.ID, err)
		}
	}

	count, err := store.CountSelfHostedAccountsInManagedNamespace(ctx)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 2 {
		t.Fatalf("count = %d, want 2 (the two self-hosted managed: rows only)", count)
	}
}

func TestCountSelfHostedAccountsInManagedNamespaceSurfacesStoreError(t *testing.T) {
	store := openTestStore(t)
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := store.CountSelfHostedAccountsInManagedNamespace(context.Background()); err == nil {
		t.Fatal("expected an error from a closed store")
	}
}
