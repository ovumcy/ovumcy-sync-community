package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/opaque"
)

// ErrTicketUsed: the ticket of a password proof was used before.
var ErrTicketUsed = errors.New("ticket_used")

// RewriteOpaqueServerKeys hands the stored key sets, oldest first, to rewrite
// and stores what it returns in their place, all in one transaction that holds
// the write lock from its start: of two processes that start at once, the
// second reads what the first has stored. An error from rewrite, or an
// unchanged list, writes nothing.
func (s *Store) RewriteOpaqueServerKeys(
	ctx context.Context,
	rewrite func(stored []models.OpaqueServerKeys) ([]models.OpaqueServerKeys, error),
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin opaque server keys: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	stored, err := listOpaqueServerKeys(ctx, tx)
	if err != nil {
		return err
	}
	next, err := rewrite(slices.Clone(stored))
	if err != nil {
		return err
	}
	if slices.Equal(stored, next) {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM opaque_server_keys`); err != nil {
		return fmt.Errorf("delete opaque server keys: %w", err)
	}
	for _, row := range next {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO opaque_server_keys (seq, key_id, sealed, keys) VALUES (?, ?, ?, ?)`,
			row.Seq, row.KeyID, row.Sealed, row.Keys); err != nil {
			return fmt.Errorf("insert opaque server keys: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit opaque server keys: %w", err) // codecov:ignore -- COMMIT after statements that all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	// The replaced rows may have held the keys unencrypted.
	s.CheckpointAfterErase(ctx)
	return nil
}

func listOpaqueServerKeys(ctx context.Context, tx *sql.Tx) ([]models.OpaqueServerKeys, error) {
	rows, err := tx.QueryContext(ctx, `SELECT seq, key_id, sealed, keys FROM opaque_server_keys ORDER BY seq`)
	if err != nil {
		return nil, fmt.Errorf("list opaque server keys: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var stored []models.OpaqueServerKeys
	for rows.Next() {
		var row models.OpaqueServerKeys
		if err := rows.Scan(&row.Seq, &row.KeyID, &row.Sealed, &row.Keys); err != nil {
			return nil, fmt.Errorf("scan opaque server keys: %w", err) // codecov:ignore -- the CHECK and NOT NULL constraints keep every stored value scannable; needs a fake driver.
		}
		stored = append(stored, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("opaque server keys rows: %w", err) // codecov:ignore -- a mid-iteration step failure needs a fake driver, the same deviation documented for ListDevicesForAccount's rows.Err() branch.
	}
	return stored, nil
}

// HasOpaqueRecords reports whether an account, or a held reset, has an OPAQUE
// registration record in the place of its bcrypt hash.
func (s *Store) HasOpaqueRecords(ctx context.Context) (bool, error) {
	var found bool
	err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM accounts WHERE substr(password_hash, 1, 8) = 'opaque1$')
		    OR EXISTS(SELECT 1 FROM pending_password_resets WHERE substr(new_password_hash, 1, 8) = 'opaque1$')`,
	).Scan(&found)
	if err != nil {
		return false, fmt.Errorf("look for opaque records: %w", err)
	}
	return found, nil
}

// CountOpaqueRecordsWithoutKeys counts the accounts and held resets whose
// registration record names a key set that is not stored: nobody can sign in
// with such a record.
func (s *Store) CountOpaqueRecordsWithoutKeys(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM (
			SELECT substr(password_hash, 9) AS named FROM accounts WHERE substr(password_hash, 1, 8) = 'opaque1$'
			UNION ALL
			SELECT substr(new_password_hash, 9) FROM pending_password_resets WHERE substr(new_password_hash, 1, 8) = 'opaque1$')
		WHERE substr(named, 1, instr(named, '$') - 1) NOT IN (SELECT key_id FROM opaque_server_keys)`,
	).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count opaque records without keys: %w", err)
	}
	return count, nil
}

// usedTicketTime is what a used ticket's row says of its expiry: a full hour,
// at least one hour after it. The hour names no moment at which somebody proved
// a password, and a clock set back a little still finds the row.
func usedTicketTime(expiresAt time.Time) int64 {
	return expiresAt.UTC().Truncate(time.Hour).Add(2 * time.Hour).Unix()
}

// UseOpaqueTicket marks a ticket as used, in a write of its own that is stored
// before the action begins. ErrTicketUsed when it is marked already: of two
// requests with one ticket exactly one goes on.
func (s *Store) UseOpaqueTicket(ctx context.Context, ticketID []byte, expiresAt time.Time) error {
	result, err := s.db.ExecContext(ctx,
		`INSERT INTO opaque_used_tickets (ticket_id, expires_unix) VALUES (?, ?) ON CONFLICT(ticket_id) DO NOTHING`,
		ticketID, usedTicketTime(expiresAt))
	if err != nil {
		return fmt.Errorf("use opaque ticket: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("use opaque ticket rows affected: %w", err) // codecov:ignore -- modernc's driver always reports RowsAffected for an INSERT; needs a fake driver.
	}
	if inserted == 0 {
		return ErrTicketUsed
	}
	return nil
}

// ErrKeySetGone: a registration record names a key set that is not stored (any
// more), so nobody could sign in with it.
var ErrKeySetGone = errors.New("opaque_key_set_gone")

// requireStoredKeySet guards every write that takes a new registration record (a
// new account, a password change, a reset, a held reset), in its transaction: the
// record's key set is still stored. Keys can be replaced while a server runs. Any
// other credential needs no key set. A held record whose key set has gone since
// is applied all the same (ApplyDuePendingPasswordReset).
func requireStoredKeySet(ctx context.Context, tx *sql.Tx, credential string) error {
	keyID, isRecord := opaque.StoredKeyID(credential)
	if !isRecord {
		return nil
	}
	var stored bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM opaque_server_keys WHERE key_id = ?)`, keyID).Scan(&stored); err != nil {
		return fmt.Errorf("look for the key set of a record: %w", err)
	}
	if !stored {
		return ErrKeySetGone
	}
	return nil
}

// DeleteExpiredOpaqueTickets deletes up to limit used tickets whose time has
// passed at cutoff. It scans the table: one row per proof since the last sweep.
func (s *Store) DeleteExpiredOpaqueTickets(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = DefaultExpiredRowsSweepLimit
	}
	result, err := s.db.ExecContext(ctx,
		`DELETE FROM opaque_used_tickets WHERE ticket_id IN (SELECT ticket_id FROM opaque_used_tickets WHERE expires_unix <= ? LIMIT ?)`,
		cutoff.Unix(), limit)
	if err != nil {
		return 0, fmt.Errorf("delete expired opaque tickets: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("delete expired opaque tickets rows affected: %w", err) // codecov:ignore -- same fake-driver-only seam as DeleteExpiredSessions.
	}
	return deleted, nil
}
