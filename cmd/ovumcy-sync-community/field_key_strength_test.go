package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/config"
	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// fieldKeyWithDistinctBytes is 32 bytes long, holds exactly n values and
// repeats no block of up to 8 bytes, so only the count can refuse it.
func fieldKeyWithDistinctBytes(n int) []byte {
	key := bytes.Repeat([]byte{0xa0}, 32)
	for i := range n {
		key[i] = 0xa0 + byte(i)
	}
	return key
}

// A weak key stops a server that protects nothing with it yet; one that
// already holds a two-factor secret starts and says how to rotate.
func TestWeakFieldKeyStopsOnlyAServerWithoutTOTPSecrets(t *testing.T) {
	store, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	if err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if _, err := store.CreateAccount(ctx, models.Account{
		ID: "owner1", Login: "owner@example.com", PasswordHash: "x",
		RecoveryCodeHash: "y", Mode: "self_hosted", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	logs := captureLog(t)
	weak := config.Config{FieldEncryptionKey: fieldKeyWithDistinctBytes(15)}

	for name, cfg := range map[string]config.Config{
		"no key":       {},
		"16 values":    {FieldEncryptionKey: fieldKeyWithDistinctBytes(16)},
		"strong again": {FieldEncryptionKey: fieldKeyWithDistinctBytes(32)},
	} {
		if err := checkFieldKeyStrength(ctx, store, cfg); err != nil || logs.Len() != 0 {
			t.Fatalf("%s: error %v, log %q; want neither", name, err, logs.String())
		}
	}

	err = checkFieldKeyStrength(ctx, store, weak)
	if err == nil || !strings.Contains(err.Error(), "FIELD_ENCRYPTION_KEY") || !strings.Contains(err.Error(), "openssl rand -hex 32") {
		t.Fatalf("a weak key with no stored secret: got %v, want a refusal that names the variable and the command", err)
	}

	if err := store.UpdateTOTPSecretAndEnabled(ctx, "owner1", "ciphertext", true); err != nil {
		t.Fatalf("store a secret: %v", err)
	}
	if err := checkFieldKeyStrength(ctx, store, weak); err != nil {
		t.Fatalf("a weak key with a stored secret must still start: %v", err)
	}
	if out := logs.String(); !strings.Contains(out, "WARNING: FIELD_ENCRYPTION_KEY ") || !strings.Contains(out, "FIELD_ENCRYPTION_KEY_PREVIOUS") {
		t.Fatalf("want a warning with the rotation steps, got %q", out)
	}

	logs.Reset()
	if err := checkFieldKeyStrength(ctx, store, config.Config{
		FieldEncryptionKey:         fieldKeyWithDistinctBytes(32),
		FieldEncryptionKeyPrevious: [][]byte{fieldKeyWithDistinctBytes(15)},
	}); err != nil {
		t.Fatalf("a weak previous key must stay usable: %v", err)
	}
	if out := logs.String(); !strings.Contains(out, "WARNING: FIELD_ENCRYPTION_KEY_PREVIOUS ") {
		t.Fatalf("want a warning about the previous key, got %q", out)
	}
	if strings.Contains(logs.String(), hex.EncodeToString(fieldKeyWithDistinctBytes(15))[:12]) {
		t.Fatal("the warning must never echo the key")
	}

	_ = store.Close()
	if err := checkFieldKeyStrength(ctx, store, weak); err == nil {
		t.Fatal("a failed count must stop startup: the weak key cannot be judged")
	}
}

func TestRunServeRefusesAWeakFieldKeyOnAFreshServer(t *testing.T) {
	t.Setenv("DB_PATH", filepath.Join(t.TempDir(), "community.sqlite"))
	t.Setenv("BIND_ADDR", "127.0.0.1:0")
	weak := hex.EncodeToString(fieldKeyWithDistinctBytes(15))
	t.Setenv("FIELD_ENCRYPTION_KEY", weak)
	if err := run([]string{"migrate"}); err != nil {
		t.Fatalf("migrate must not judge the key: %v", err)
	}

	err := run([]string{"serve"})
	if err == nil || !strings.Contains(err.Error(), "FIELD_ENCRYPTION_KEY") || strings.Contains(err.Error(), weak) {
		t.Fatalf("got %v, want a refusal that names the variable and not the key", err)
	}
}
