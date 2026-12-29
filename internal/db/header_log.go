package db

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// maxBackupHeaders is how many of an account's newest header records are kept.
const maxBackupHeaders = 1024

// writeListedBlob stores the backup of an account with a registry together with
// its header record. blob.HeaderRecord is what registry.VerifyEnvelope
// returned; without one the table's constraints fail the whole write.
func writeListedBlob(
	ctx context.Context,
	tx *sql.Tx,
	generationCeiling int64,
	blob models.EncryptedBlob,
	expectedGeneration *int64,
) error {
	if err := writeEncryptedBlob(ctx, tx, generationCeiling, blob, expectedGeneration); err != nil {
		return err
	}
	// A pre-upgrade generation far above the ceiling may give way to a lower one
	// (LegacyRowFloor). The log always ends with the stored backup.
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM backup_headers WHERE account_id = ? AND counter >= ?`, blob.AccountID, blob.Generation); err != nil {
		return fmt.Errorf("drop later backup headers: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO backup_headers (account_id, counter, record) VALUES (?, ?, ?)`,
		blob.AccountID, blob.Generation, blob.HeaderRecord); err != nil {
		return fmt.Errorf("append backup header: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
DELETE FROM backup_headers
WHERE account_id = ?1
  AND counter <= (SELECT counter FROM backup_headers WHERE account_id = ?1 ORDER BY counter DESC LIMIT 1 OFFSET ?2)`,
		blob.AccountID, maxBackupHeaders); err != nil {
		return fmt.Errorf("trim backup headers: %w", err)
	}
	return nil
}

// listBackupHeadersSQL reads the newest counter and the records from a counter
// in one statement, like listRegistryEntriesSQL: a start past the newest record
// still gives that one row, for its counter.
const listBackupHeadersSQL = `
SELECT (SELECT MAX(counter) FROM backup_headers WHERE account_id = ?1), counter, record
FROM backup_headers
WHERE account_id = ?1
  AND counter >= MIN(?2, (SELECT MAX(counter) FROM backup_headers WHERE account_id = ?1))
ORDER BY counter
LIMIT ?3`

// ListBackupHeaders returns at most limit of the account's header records from
// fromCounter on, in order.
func (s *Store) ListBackupHeaders(ctx context.Context, accountID string, fromCounter int64, limit int) (models.HeaderLogPage, error) {
	rows, err := s.db.QueryContext(ctx, listBackupHeadersSQL, accountID, fromCounter, limit)
	if err != nil {
		return models.HeaderLogPage{}, fmt.Errorf("list backup headers: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var page models.HeaderLogPage
	for rows.Next() {
		var newest, counter int64
		var record []byte
		if err := rows.Scan(&newest, &counter, &record); err != nil {
			return models.HeaderLogPage{}, fmt.Errorf("scan backup header: %w", err) // codecov:ignore -- both counters are integer keys and []byte takes every value; needs a fake driver.
		}
		page.NewestCounter = &newest
		if counter >= fromCounter {
			page.Records = append(page.Records, record)
		}
	}
	if err := rows.Err(); err != nil {
		return models.HeaderLogPage{}, fmt.Errorf("backup headers rows: %w", err) // codecov:ignore -- a mid-iteration step failure needs a fake driver, the same deviation documented for ListDevicesForAccount's rows.Err() branch.
	}
	return page, nil
}
