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
	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/opaque"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// openSignInKeys makes the server's sign-in keys at the first start and checks
// on every later one that they open. Keys that do not open stop the start; it
// never makes new ones in their place. It returns the one server object of the
// process: the tickets it gives open in no other.
func openSignInKeys(ctx context.Context, store *db.Store, cfg config.Config) (*opaque.Server, error) {
	keys, err := services.OpenSignInKeys(ctx, store, cfg.FieldEncryptionKey, cfg.FieldEncryptionKeyPrevious)
	switch {
	case errors.Is(err, services.ErrSignInKeysLocked):
		return nil, fmt.Errorf("%w: the server's sign-in keys are encrypted and FIELD_ENCRYPTION_KEY is not set or not the key they were encrypted under: set the right value, and after a rotation list the old one in FIELD_ENCRYPTION_KEY_PREVIOUS; only if that value is lost, make new keys with `ovumcy-sync-community replace-sign-in-keys` (docs/troubleshooting.md)", err)
	case errors.Is(err, services.ErrSignInKeysDamaged):
		return nil, fmt.Errorf("%w: restore the database from a backup, or make new keys with `ovumcy-sync-community replace-sign-in-keys` (docs/troubleshooting.md)", err)
	case errors.Is(err, services.ErrSignInKeysMissing):
		return nil, fmt.Errorf("%w: accounts sign in with keys of this server that the database no longer holds: restore the database from a backup, or make new keys with `ovumcy-sync-community replace-sign-in-keys -confirm`, after which each of these accounts resets its password with the recovery code (docs/troubleshooting.md)", err)
	case err != nil:
		return nil, fmt.Errorf("open sign-in keys: %w", err)
	}
	server, err := services.NewSignInServer(keys)
	if err != nil {
		return nil, err // codecov:ignore -- OpenSignInKeys has read every set with the lengths and the key that NewServer asks for; only a record for unknown names that was changed under the right field key gets here.
	}
	if !keys.Encrypted {
		logging.Warnf("WARNING: FIELD_ENCRYPTION_KEY is not set, so the server's sign-in keys are stored unencrypted and a copy of the database is enough to guess passwords; set it to the output of `openssl rand -hex 32`, keep it apart from the database backup, and restart")
	}
	if keys.WereReadable {
		log.Print("the server's sign-in keys were stored unencrypted and are encrypted under FIELD_ENCRYPTION_KEY now; destroy older copies of the database")
	}
	orphans, err := store.CountOpaqueRecordsWithoutKeys(ctx)
	if err != nil {
		return nil, err // codecov:ignore -- OpenSignInKeys has just read and written the same tables; needs a failure between the two.
	}
	// No stop: `replace-sign-in-keys -delete-lost` leaves such records on purpose.
	if orphans > 0 {
		logging.Warnf("WARNING: %d accounts or held password resets need a set of the server's sign-in keys that the database no longer holds, and these people can sign in only after a reset with the recovery code; if you did not delete it with `replace-sign-in-keys -delete-lost`, somebody else changed the database: restore it from a backup (docs/troubleshooting.md)", orphans)
	}
	return server, nil
}

// runReplaceSignInKeys backs the `replace-sign-in-keys` operator subcommand. It
// adds a new set of sign-in keys; with -delete-lost it also deletes the sets
// that no longer open. Without -confirm it only reports, as stable key=value
// lines, what it found.
func runReplaceSignInKeys(cfg config.Config, args []string, w io.Writer) error {
	flagSet := flag.NewFlagSet("replace-sign-in-keys", flag.ContinueOnError)
	flagSet.SetOutput(io.Discard)
	confirmed := flagSet.Bool("confirm", false, "make new keys")
	deleteLost := flagSet.Bool("delete-lost", false, "delete the keys that do not open")
	if err := flagSet.Parse(args); err != nil {
		return err
	}
	if flagSet.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q; the flags are -confirm and -delete-lost", flagSet.Arg(0))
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
	found, err := services.ReplaceSignInKeys(ctx, store, cfg.FieldEncryptionKey, cfg.FieldEncryptionKeyPrevious, *confirmed, *deleteLost)
	if errors.Is(err, services.ErrSignInKeysLocked) {
		return fmt.Errorf("%w: nothing was changed: %d stored key sets do not open; set FIELD_ENCRYPTION_KEY and FIELD_ENCRYPTION_KEY_PREVIOUS to the values they were encrypted under, or, only if those are lost or the sets are damaged and there is no backup, set a new FIELD_ENCRYPTION_KEY and add -delete-lost", err, found.Lost)
	}
	if err != nil {
		return fmt.Errorf("replace sign-in keys: %w", err)
	}
	report := fmt.Sprintf("sign_in_keys_opened=%d\nsign_in_keys_lost=%d\nsign_in_keys_replaced=%t\n", found.Opened, found.Lost, *confirmed)
	if *confirmed {
		report += fmt.Sprintf("sign_in_keys_encrypted=%t\n", len(cfg.FieldEncryptionKey) > 0)
	}
	_, err = io.WriteString(w, report)
	return err
}
