package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"

	"github.com/ovumcy/ovumcy-sync-community/internal/config"
	"github.com/ovumcy/ovumcy-sync-community/internal/db"
)

// checkFieldKeyStrength refuses a weak FIELD_ENCRYPTION_KEY while no account
// has a stored TOTP secret. Once one has, refusing could lock its owner out, so
// the server starts and repeats the rotation steps on every start. The count
// does not tell which key a secret is under.
func checkFieldKeyStrength(ctx context.Context, store *db.Store, cfg config.Config) error {
	if slices.ContainsFunc(cfg.FieldEncryptionKeyPrevious, config.WeakFieldKey) {
		log.Printf("WARNING: FIELD_ENCRYPTION_KEY_PREVIOUS holds a weak key; remove it once every 2FA owner has verified a code since the rotation")
	}
	if len(cfg.FieldEncryptionKey) == 0 || !config.WeakFieldKey(cfg.FieldEncryptionKey) {
		return nil
	}
	count, err := store.CountAccountsWithTOTPSecret(ctx)
	if err != nil {
		return fmt.Errorf("check FIELD_ENCRYPTION_KEY strength: %w", err)
	}
	if count == 0 {
		return errors.New("FIELD_ENCRYPTION_KEY is too weak (too few distinct byte values): set one generated with `openssl rand -hex 32`, or unset it to run without 2FA")
	}
	log.Printf("WARNING: FIELD_ENCRYPTION_KEY is too weak (too few distinct byte values) and 2FA secrets are stored; rotate it: set FIELD_ENCRYPTION_KEY to the output of `openssl rand -hex 32`, put the old value first in FIELD_ENCRYPTION_KEY_PREVIOUS, and restart")
	return nil
}
