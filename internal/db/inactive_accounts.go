package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// accountActivityStalePredicate holds back an accounts.last_active_at write
// until the stored instant is an hour older than ?1, so the per-request
// session touch does not rewrite the account row on every request. An
// unreadable stored value is overwritten, and a clock that steps back never
// moves the stored instant backwards.
const accountActivityStalePredicate = `(last_active_at IS NULL OR julianday(last_active_at) IS NULL
	  OR julianday(last_active_at) < julianday(?1) - 1.0 / 24)`

const (
	touchAccountActivitySQL = `UPDATE accounts SET last_active_at = ?1
	WHERE id = ?2 AND ` + accountActivityStalePredicate
	touchAccountActivityBySessionSQL = `UPDATE accounts SET last_active_at = ?1
	WHERE id = (SELECT account_id FROM sessions WHERE id = ?2) AND ` + accountActivityStalePredicate
)

// touchAccountActivity records at as accountID's last activity instant
// (subject to accountActivityStalePredicate) inside the caller's execer.
func touchAccountActivity(ctx context.Context, execer accountExecer, accountID string, at time.Time) error {
	if _, err := execer.ExecContext(ctx, touchAccountActivitySQL, at.UTC().Format(time.RFC3339Nano), accountID); err != nil {
		return fmt.Errorf("touch account activity: %w", err)
	}
	return nil
}

// inactiveSelfHostedAccountPredicate is the one definition of "inactive since
// ?1" the listing and the erase share: a self-hosted account whose recorded
// activity (last_active_at, else created_at) is older than the cutoff and
// that holds no session, device, blob or recovery-key package touched at or
// after it. Any unreadable instant keeps the account: julianday() of it is
// NULL, which fails the first comparison and matches the NOT EXISTS probes.
const inactiveSelfHostedAccountPredicate = `accounts.mode = 'self_hosted'
	  AND julianday(COALESCE(accounts.last_active_at, accounts.created_at)) < julianday(?1)
	  AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.account_id = accounts.id
	      AND (julianday(s.last_seen_at) IS NULL OR julianday(s.last_seen_at) >= julianday(?1)))
	  AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.account_id = accounts.id
	      AND (julianday(d.last_seen_at) IS NULL OR julianday(d.last_seen_at) >= julianday(?1)))
	  AND NOT EXISTS (SELECT 1 FROM encrypted_blobs b WHERE b.account_id = accounts.id
	      AND (julianday(b.updated_at) IS NULL OR julianday(b.updated_at) >= julianday(?1)))
	  AND NOT EXISTS (SELECT 1 FROM recovery_key_packages r WHERE r.account_id = accounts.id
	      AND (julianday(r.updated_at) IS NULL OR julianday(r.updated_at) >= julianday(?1)))`

const (
	listInactiveSelfHostedAccountsSQL = `SELECT id FROM accounts WHERE ` + inactiveSelfHostedAccountPredicate + `
	  AND id > ?2 ORDER BY id LIMIT ?3`
	inactiveSelfHostedAccountSQL = `SELECT 1 FROM accounts WHERE id = ?2 AND ` + inactiveSelfHostedAccountPredicate
	deleteSelfHostedAccountSQL   = `DELETE FROM accounts WHERE id = ? AND mode = 'self_hosted'`
)

// DefaultInactiveAccountSweepLimit is the listing page size when the caller
// passes a non-positive limit.
const DefaultInactiveAccountSweepLimit = 500

// InactiveSweepMaxGap is the longest silence between two retention-sweep runs
// that still counts as the server having been up: the sweep runs daily, so a
// gap past three days means the server was off, its clock jumped, a backup
// was restored, or the setting was just enabled.
const InactiveSweepMaxGap = 72 * time.Hour

const (
	// inactiveSweepGapDays is InactiveSweepMaxGap in the days julianday()
	// returns.
	inactiveSweepGapDays = float64(InactiveSweepMaxGap / (24 * time.Hour))

	// inactiveSweepHeartbeatGapSQL reads the distance, in days, between ?1
	// and the stored heartbeat. NULL when the stored instant is unreadable.
	inactiveSweepHeartbeatGapSQL = `SELECT julianday(?1) - julianday(seen_at) FROM inactive_sweep_heartbeat WHERE id = 1`
	creditInactiveSweepGapSQL    = `UPDATE accounts SET last_active_at = ?1
	WHERE mode = 'self_hosted' AND julianday(COALESCE(last_active_at, created_at)) < julianday(?1)`
	upsertInactiveSweepHeartbeatSQL = `INSERT INTO inactive_sweep_heartbeat (id, seen_at) VALUES (1, ?1)
	ON CONFLICT(id) DO UPDATE SET seen_at = excluded.seen_at`
)

// CreditInactiveSweepGap makes the retention clock count only while the sweep
// is running. In one transaction it reads the heartbeat (the instant of the
// previous call); when there is none, when it is unreadable, or when it lies
// more than InactiveSweepMaxGap from now in either direction, it credits every
// self-hosted account whose recorded activity (last_active_at, else
// created_at) is older than now with now as its last activity. It then stores
// now as the heartbeat. It reports whether a gap was credited; the caller
// erases nothing in that run. Managed accounts are never touched.
func (s *Store) CreditInactiveSweepGap(ctx context.Context, now time.Time) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin credit inactive sweep gap: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	nowText := now.UTC().Format(time.RFC3339Nano)
	var gapDays sql.NullFloat64
	err = tx.QueryRowContext(ctx, inactiveSweepHeartbeatGapSQL, nowText).Scan(&gapDays)
	credit := false
	switch {
	case errors.Is(err, sql.ErrNoRows):
		credit = true
	case err != nil:
		return false, fmt.Errorf("read inactive sweep heartbeat: %w", err)
	default:
		credit = !gapDays.Valid || gapDays.Float64 > inactiveSweepGapDays || gapDays.Float64 < -inactiveSweepGapDays
	}

	if credit {
		if _, err := tx.ExecContext(ctx, creditInactiveSweepGapSQL, nowText); err != nil {
			return false, fmt.Errorf("credit inactive sweep gap: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, upsertInactiveSweepHeartbeatSQL, nowText); err != nil {
		return false, fmt.Errorf("store inactive sweep heartbeat: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit credit inactive sweep gap: %w", err) // codecov:ignore -- on this store's single-connection sqlite (WAL, busy_timeout) a COMMIT whose statements all succeeded has no deterministically injectable in-process failure; needs a fake driver.
	}
	return credit, nil
}

// ListInactiveSelfHostedAccountIDs returns up to limit ids of self-hosted
// accounts inactive since cutoff (inactiveSelfHostedAccountPredicate), in id
// order, starting strictly after afterID ("" starts at the first). Managed
// accounts are never listed: their retention is the lapse sweep's.
func (s *Store) ListInactiveSelfHostedAccountIDs(ctx context.Context, cutoff time.Time, afterID string, limit int) ([]string, error) {
	if limit <= 0 {
		limit = DefaultInactiveAccountSweepLimit
	}
	rows, err := s.db.QueryContext(ctx, listInactiveSelfHostedAccountsSQL,
		cutoff.UTC().Format(time.RFC3339Nano), afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("list inactive self-hosted account ids: %w", err)
	}
	defer func() { _ = rows.Close() }()

	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan inactive self-hosted account id: %w", err) // codecov:ignore -- id is a NOT NULL TEXT primary key, so scanning it into a string cannot fail once the query ran; needs a fake driver.
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list inactive self-hosted account ids rows: %w", err) // codecov:ignore -- same deviation as ListLapsedManagedAccountIDs' rows.Err branch: a mid-iteration step failure is not deterministically injectable in-process.
	}
	return ids, nil
}

// DeleteInactiveSelfHostedAccount erases accountID like the other account
// erases (deleteAccountRows: every accountChildTables row and the account
// row, in one transaction) but only when it is still a self-hosted account
// inactive since cutoff when the transaction runs. The check runs before the
// child rows go, under the write lock the transaction takes at begin, so a
// session used between the listing and this call keeps the account.
// ErrNotFound when the account is gone or no longer qualifies; nothing is
// erased then. The caller checkpoints the WAL (CheckpointAfterErase) once
// per page.
func (s *Store) DeleteInactiveSelfHostedAccount(ctx context.Context, accountID string, cutoff time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete inactive account: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var one int
	err = tx.QueryRowContext(ctx, inactiveSelfHostedAccountSQL,
		cutoff.UTC().Format(time.RFC3339Nano), accountID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("recheck inactive account: %w", err)
	}

	if err := deleteAccountRows(ctx, tx, accountID, deleteSelfHostedAccountSQL); err != nil {
		return err // codecov:ignore -- the recheck above found the self-hosted row under the write lock, so the delete cannot miss it; a child-table failure here needs a table dropped between two statements of one transaction.
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete inactive account: %w", err) // codecov:ignore -- on this store's single-connection sqlite (WAL, busy_timeout) a COMMIT whose statements all succeeded has no deterministically injectable in-process failure; needs a fake driver.
	}
	return nil
}
