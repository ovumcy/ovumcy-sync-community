package db

import (
	"context"
	"database/sql"
	"fmt"
)

// clearDeviceLabelsSQL has the condition of hasRegistry.
const clearDeviceLabelsSQL = `
UPDATE devices SET device_label = ''
WHERE account_id = ?1 AND device_label <> ''
  AND (EXISTS (SELECT 1 FROM device_registry_entries WHERE account_id = ?1)
    OR EXISTS (SELECT 1 FROM managed_expected_entries WHERE account_id = ?1))`

// clearDeviceLabels empties the labels of an account with a registry, which
// holds the names encrypted. Labels get there before the first entry or with a
// restored database, so every write that finds or makes a registry calls it.
// After a commit that cleared any, the caller runs CheckpointAfterErase.
func clearDeviceLabels(ctx context.Context, tx *sql.Tx, accountID string) (cleared bool, err error) {
	result, err := tx.ExecContext(ctx, clearDeviceLabelsSQL, accountID)
	if err != nil {
		return false, fmt.Errorf("clear device labels: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("clear device labels rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded; needs a fake driver.
	}
	return rows > 0, nil
}
