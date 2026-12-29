package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"

	"github.com/ovumcy/ovumcy-sync-community/internal/config"
	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// openSignInKeys makes the server's sign-in keys at the first start and checks
// on every later one that they open. Keys that do not open stop the start; it
// never makes new ones in their place.
func openSignInKeys(ctx context.Context, store *db.Store, cfg config.Config) error {
	keys, err := services.OpenSignInKeys(ctx, store, cfg.FieldEncryptionKey, cfg.FieldEncryptionKeyPrevious)
	switch {
	case errors.Is(err, services.ErrSignInKeysLocked):
		return fmt.Errorf("%w: the server's sign-in keys are encrypted and FIELD_ENCRYPTION_KEY is not set or not the key they were encrypted under: set the right value, and after a rotation list the old one in FIELD_ENCRYPTION_KEY_PREVIOUS; only if that value is lost, make new keys with `ovumcy-sync-community replace-sign-in-keys` (docs/troubleshooting.md)", err)
	case errors.Is(err, services.ErrSignInKeysDamaged):
		return fmt.Errorf("%w: restore the database from a backup, or make new keys with `ovumcy-sync-community replace-sign-in-keys` (docs/troubleshooting.md)", err)
	case err != nil:
		return fmt.Errorf("open sign-in keys: %w", err)
	}
	if !keys.Encrypted {
		log.Print("WARNING: FIELD_ENCRYPTION_KEY is not set, so the server's sign-in keys are stored unencrypted and a copy of the database is enough to guess passwords; set it to the output of `openssl rand -hex 32`, keep it apart from the database backup, and restart")
	}
	return nil
}

// runReplaceSignInKeys backs the `replace-sign-in-keys` operator subcommand. It
// adds a new set of sign-in keys and deletes the sets that no longer open.
// Without -confirm it only reports, as stable key=value lines, what it found.
func runReplaceSignInKeys(cfg config.Config, args []string, w io.Writer) error {
	flagSet := flag.NewFlagSet("replace-sign-in-keys", flag.ContinueOnError)
	flagSet.SetOutput(io.Discard)
	confirmed := flagSet.Bool("confirm", false, "make new keys and delete the ones that do not open")
	if err := flagSet.Parse(args); err != nil {
		return err
	}
	if flagSet.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q; the only flag is -confirm", flagSet.Arg(0))
	}

	store, err := db.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() {
		_ = store.Close()
	}()

	ctx := context.Background()
	ready, err := store.SchemaReady(ctx)
	if err != nil {
		return fmt.Errorf("check schema: %w", err)
	}
	if !ready {
		return errSchemaNotCurrent
	}
	if err := checkFieldKeyStrength(ctx, store, cfg); err != nil {
		return err
	}
	found, err := services.ReplaceSignInKeys(ctx, store, cfg.FieldEncryptionKey, cfg.FieldEncryptionKeyPrevious, *confirmed)
	if err != nil {
		return fmt.Errorf("replace sign-in keys: %w", err)
	}
	_, err = fmt.Fprintf(w,
		"sign_in_keys_opened=%d\nsign_in_keys_lost=%d\nsign_in_keys_replaced=%t\nsign_in_keys_encrypted=%t\n",
		found.Opened, found.Lost, *confirmed, len(cfg.FieldEncryptionKey) > 0)
	return err
}
