package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// ErrRegistryConflict refuses an append whose expected newest entry is not the
// stored one.
var ErrRegistryConflict = errors.New("registry_conflict")

// listRegistryEntriesSQL reads the newest entry's name and the entries from a
// seq in one statement, so a start-over cannot land between the two. The start
// is held at the newest entry: a seq past it still gives that one row, for its
// name; without a registry there is none. The rows come in index order, so a
// reader that stops early never loads the rest of the chain.
const listRegistryEntriesSQL = `
SELECT
  (SELECT MAX(seq) FROM device_registry_entries WHERE account_id = ?1),
  (SELECT entry_hash FROM device_registry_entries WHERE account_id = ?1 ORDER BY seq DESC LIMIT 1),
  seq, epoch, entry_hash, body, sig, cosig
FROM device_registry_entries
WHERE account_id = ?1
  AND seq >= MIN(?2, (SELECT MAX(seq) FROM device_registry_entries WHERE account_id = ?1))
ORDER BY seq`

// ListRegistryEntries returns the account's registry entries from fromSeq in
// order. It stops before the entry that would take the bodies past maxBytes,
// but always returns the first, so a reader paging by seq moves forward.
func (s *Store) ListRegistryEntries(ctx context.Context, accountID string, fromSeq int64, maxBytes int) (models.RegistryPage, error) {
	rows, err := s.db.QueryContext(ctx, listRegistryEntriesSQL, accountID, fromSeq)
	if err != nil {
		return models.RegistryPage{}, fmt.Errorf("list registry entries: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var page models.RegistryPage
	total := 0
	for rows.Next() {
		var newest models.RegistryHead
		var entry models.RegistryEntry
		var cosig sql.NullString
		if err := rows.Scan(&newest.Seq, &newest.EntryHashHex,
			&entry.Seq, &entry.Epoch, &entry.EntryHashHex, &entry.Body, &entry.SigHex, &cosig); err != nil {
			return models.RegistryPage{}, fmt.Errorf("scan registry entry: %w", err)
		}
		page.Newest = &newest
		total += len(entry.Body)
		if entry.Seq < fromSeq || total > maxBytes && len(page.Entries) > 0 {
			break
		}
		entry.CosigHex = cosig.String
		page.Entries = append(page.Entries, entry)
	}
	if err := rows.Err(); err != nil {
		return models.RegistryPage{}, fmt.Errorf("registry entries rows: %w", err) // codecov:ignore -- a mid-iteration step failure needs a fake driver, the same deviation documented for ListDevicesForAccount's rows.Err() branch.
	}
	return page, nil
}

// RegistryBodies returns the bodies of the whole chain, oldest first, for
// registry.Restore. The read holds no lock: a write judged against it must
// append with the hash of the newest entry it saw.
func (s *Store) RegistryBodies(ctx context.Context, accountID string) ([][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT body FROM device_registry_entries WHERE account_id = ? ORDER BY seq`, accountID)
	if err != nil {
		return nil, fmt.Errorf("read registry bodies: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var bodies [][]byte
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			return nil, fmt.Errorf("scan registry body: %w", err) // codecov:ignore -- []byte takes every SQLite value and the column is NOT NULL; needs a fake driver.
		}
		bodies = append(bodies, body)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("registry bodies rows: %w", err) // codecov:ignore -- a mid-iteration step failure needs a fake driver, the same deviation documented for ListDevicesForAccount's rows.Err() branch.
	}
	return bodies, nil
}

// GetEpochDelivery returns the delivery stored for one device of the account.
func (s *Store) GetEpochDelivery(ctx context.Context, accountID, recipientID string) (models.EpochDelivery, error) {
	var delivery models.EpochDelivery
	err := s.db.QueryRowContext(
		ctx,
		`SELECT recipient_id, epoch, body, sig FROM epoch_key_deliveries WHERE account_id = ? AND recipient_id = ?`,
		accountID, recipientID,
	).Scan(&delivery.RecipientID, &delivery.Epoch, &delivery.Body, &delivery.SigHex)
	if errors.Is(err, sql.ErrNoRows) {
		return models.EpochDelivery{}, ErrNotFound
	}
	if err != nil {
		return models.EpochDelivery{}, fmt.Errorf("epoch delivery lookup: %w", err)
	}
	return delivery, nil
}

// GetRecoveryPackageV2 returns the account's protocol 2 recovery package.
func (s *Store) GetRecoveryPackageV2(ctx context.Context, accountID string) (models.RecoveryPackageV2, error) {
	var recoveryPackage models.RecoveryPackageV2
	err := s.db.QueryRowContext(
		ctx,
		`SELECT recovery_key_id, epoch, body, sig FROM recovery_packages_v2 WHERE account_id = ?`,
		accountID,
	).Scan(&recoveryPackage.RecoveryKeyID, &recoveryPackage.Epoch, &recoveryPackage.Body, &recoveryPackage.SigHex)
	if errors.Is(err, sql.ErrNoRows) {
		return models.RecoveryPackageV2{}, ErrNotFound
	}
	if err != nil {
		return models.RecoveryPackageV2{}, fmt.Errorf("recovery package v2 lookup: %w", err)
	}
	return recoveryPackage, nil
}

// The functions below write inside the caller's transaction. They check
// neither the session nor a signature: the caller holds the write to its
// session (requireLiveSession) and has judged the objects with the registry
// package before it opens the transaction.

// appendRegistryEntrySQL inserts only as the successor of the entry whose hash
// is ?8 (empty for none), so one statement decides both seq and the predecessor.
const appendRegistryEntrySQL = `
INSERT INTO device_registry_entries (account_id, seq, epoch, entry_hash, body, sig, cosig)
SELECT ?1, ?2, ?3, ?4, ?5, ?6, NULLIF(?7, '')
WHERE COALESCE((SELECT MAX(seq) FROM device_registry_entries WHERE account_id = ?1), -1) = ?2 - 1
  AND COALESCE((SELECT entry_hash FROM device_registry_entries WHERE account_id = ?1 ORDER BY seq DESC LIMIT 1), '') = ?8`

// appendRegistryEntries adds entries after the newest stored one while its
// hash equals expectedHashHex (empty for an account without a registry), else
// ErrRegistryConflict; the caller then rolls back.
func appendRegistryEntries(ctx context.Context, tx *sql.Tx, accountID, expectedHashHex string, entries []models.RegistryEntry) error {
	previous := expectedHashHex
	for _, entry := range entries {
		result, err := tx.ExecContext(ctx, appendRegistryEntrySQL,
			accountID, entry.Seq, entry.Epoch, entry.EntryHashHex, entry.Body, entry.SigHex, entry.CosigHex, previous)
		if err != nil {
			return fmt.Errorf("append registry entry: %w", err)
		}
		inserted, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("append registry entry rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded; needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch.
		}
		if inserted == 0 {
			return ErrRegistryConflict
		}
		previous = entry.EntryHashHex
	}
	return nil
}

// storeEpochDeliveries stores deliveries of one epoch and drops every stored
// delivery of another: only the current epoch key opens the current backup,
// and a device removed by the change keeps no row.
func storeEpochDeliveries(ctx context.Context, tx *sql.Tx, accountID string, epoch int64, deliveries []models.EpochDelivery) error {
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM epoch_key_deliveries WHERE account_id = ? AND epoch <> ?`, accountID, epoch); err != nil {
		return fmt.Errorf("drop old epoch deliveries: %w", err)
	}
	for _, delivery := range deliveries {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO epoch_key_deliveries (account_id, recipient_id, epoch, body, sig)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(account_id, recipient_id) DO UPDATE SET
  epoch = excluded.epoch,
  body = excluded.body,
  sig = excluded.sig`,
			accountID, delivery.RecipientID, epoch, delivery.Body, delivery.SigHex); err != nil {
			return fmt.Errorf("store epoch delivery: %w", err)
		}
	}
	return nil
}

// storeRecoveryPackageV2 replaces the account's protocol 2 recovery package.
func storeRecoveryPackageV2(ctx context.Context, tx *sql.Tx, accountID string, recoveryPackage models.RecoveryPackageV2) error {
	if _, err := tx.ExecContext(ctx, `
INSERT INTO recovery_packages_v2 (account_id, recovery_key_id, epoch, body, sig)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(account_id) DO UPDATE SET
  recovery_key_id = excluded.recovery_key_id,
  epoch = excluded.epoch,
  body = excluded.body,
  sig = excluded.sig`,
		accountID, recoveryPackage.RecoveryKeyID, recoveryPackage.Epoch, recoveryPackage.Body, recoveryPackage.SigHex); err != nil {
		return fmt.Errorf("store recovery package v2: %w", err)
	}
	return nil
}

// registryStateTables hold an account's whole protocol 2 state beside its blob.
var registryStateTables = [...]string{
	"device_registry_entries",
	"epoch_key_deliveries",
	"recovery_packages_v2",
	"backup_headers",
}

// deleteRegistryState clears the account's protocol 2 state for a start-over.
func deleteRegistryState(ctx context.Context, tx *sql.Tx, accountID string) error {
	for _, table := range registryStateTables {
		if _, err := tx.ExecContext(
			ctx,
			`DELETE FROM `+table+` WHERE account_id = ?`, // #nosec G202 -- table ranges only over the fixed registryStateTables list, never user input; account_id is bound as a placeholder
			accountID,
		); err != nil {
			return fmt.Errorf("delete account %s rows: %w", table, err)
		}
	}
	return nil
}
