package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

var (
	// ErrNamedEntryMissing refuses a write that would leave the chain without
	// the registry entry the managed service remembers.
	ErrNamedEntryMissing = errors.New("named_entry_missing")
	// ErrStatePermissionRequired refuses a managed phrase change or start-over
	// without a live permission for exactly this account, operation and key.
	ErrStatePermissionRequired = errors.New("state_permission_required")
	// ErrStateWritesClosed refuses a managed write that a mint without
	// permissions overtook.
	ErrStateWritesClosed = errors.New("state_writes_closed")
)

// The operations a managed state permission is issued for.
const (
	PermitPhraseChange = "phrase_change"
	PermitStartOver    = "start_over"
)

// ManagedMint is what a bridge mint asks of the store beside its session.
type ManagedMint struct {
	Session     models.Session
	MaxSessions int
	// AuthorizedAt nil skips the revoke check; the bridge always sets it.
	AuthorizedAt *time.Time
	// StateWrites says that the caller issues state permissions, which opens
	// the account's protocol 2 writes (recordStateWritesSQL).
	StateWrites bool
	// ExpectedEntry is the newest entry the managed service remembers.
	ExpectedEntry *models.RegistryHead
}

// requireStoredEntrySQL keeps the named entry as outstanding unless the chain
// contains it or a start-over replaced it. A later mint's name replaces an
// earlier one's; a name already answered leaves the row alone.
const requireStoredEntrySQL = `
INSERT INTO managed_expected_entries (account_id, seq, entry_hash, named_as_of)
SELECT ?1, ?2, ?3, ?4
WHERE NOT EXISTS (SELECT 1 FROM device_registry_entries WHERE account_id = ?1 AND seq = ?2 AND entry_hash = ?3)
  AND NOT EXISTS (SELECT 1 FROM replaced_registry_entries WHERE account_id = ?1 AND entry_hash = ?3)
ON CONFLICT(account_id) DO UPDATE SET
  seq = excluded.seq,
  entry_hash = excluded.entry_hash,
  named_as_of = excluded.named_as_of
WHERE excluded.named_as_of >= managed_expected_entries.named_as_of`

// recordStateWritesSQL lets the latest mint decide whether the account may write
// protocol 2 state: a managed service that went back to a build without
// permissions must not leave a new registry its owner could not start over
// from. An account that has a registry, one named as lost included, stays open,
// or its devices could store no backup at all.
const recordStateWritesSQL = `
UPDATE accounts SET bridge_state_writes = ?2 OR (bridge_state_writes AND (
  EXISTS (SELECT 1 FROM device_registry_entries WHERE account_id = ?1)
  OR EXISTS (SELECT 1 FROM managed_expected_entries WHERE account_id = ?1)))
WHERE id = ?1`

// applyManagedMint records what the mint says about the account's registry and
// reads what the account holds, inside the mint's transaction.
func applyManagedMint(ctx context.Context, tx *sql.Tx, mint ManagedMint) (models.ManagedState, error) {
	accountID := mint.Session.AccountID
	if _, err := tx.ExecContext(ctx, recordStateWritesSQL, accountID, mint.StateWrites); err != nil {
		return models.ManagedState{}, fmt.Errorf("record managed state writes: %w", err)
	}
	if mint.ExpectedEntry != nil {
		if _, err := tx.ExecContext(ctx, requireStoredEntrySQL,
			accountID, mint.ExpectedEntry.Seq, mint.ExpectedEntry.EntryHashHex, mint.AuthorizedAt.UnixNano()); err != nil {
			return models.ManagedState{}, fmt.Errorf("name expected registry entry: %w", err)
		}
	}
	return readManagedState(ctx, tx, accountID)
}

func readManagedState(ctx context.Context, tx *sql.Tx, accountID string) (models.ManagedState, error) {
	var state models.ManagedState
	var seq sql.NullInt64
	var hash sql.NullString
	err := tx.QueryRowContext(ctx, `
SELECT
  (SELECT phrase_fingerprint_hex FROM recovery_key_packages WHERE account_id = ?1),
  (SELECT recovery_key_id FROM recovery_packages_v2 WHERE account_id = ?1),
  (SELECT MAX(seq) FROM device_registry_entries WHERE account_id = ?1),
  (SELECT entry_hash FROM device_registry_entries WHERE account_id = ?1 ORDER BY seq DESC LIMIT 1),
  EXISTS (SELECT 1 FROM managed_expected_entries WHERE account_id = ?1)`, accountID,
	).Scan(&state.PhraseFingerprintHex, &state.RecoveryKeyID, &seq, &hash, &state.NamedEntryMissing)
	if err != nil {
		return models.ManagedState{}, fmt.Errorf("read managed state: %w", err)
	}
	if seq.Valid {
		state.NewestEntry = &models.RegistryHead{Seq: seq.Int64, EntryHashHex: hash.String}
	}
	return state, nil
}

// GrantStatePermission stores permission for its managed account in place of an
// earlier one, and drops every expired one. ErrNotFound without such a managed
// account, ErrAccountLapsed on a lapsed one, ErrManagedAuthorizationRevoked
// when authorizedAt is not later than the newest stamped revoke.
func (s *Store) GrantStatePermission(ctx context.Context, permission models.StatePermission, authorizedAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin grant state permission: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var lapsed bool
	var revokedAsOf int64
	err = tx.QueryRowContext(ctx,
		`SELECT lapsed_at IS NOT NULL, `+revokedAsOfSQL+` FROM accounts WHERE id = ? AND mode = 'managed'`,
		permission.AccountID).Scan(&lapsed, &revokedAsOf)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return fmt.Errorf("find managed account for state permission: %w", err)
	case lapsed:
		return ErrAccountLapsed
	case revokedAsOf >= authorizedAt.UnixNano():
		return ErrManagedAuthorizationRevoked
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM managed_state_permissions WHERE valid_until <= ?`, s.now().UnixNano()); err != nil {
		return fmt.Errorf("drop expired state permissions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO managed_state_permissions (account_id, token_hash, operation, recovery_key_id, valid_until)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(account_id) DO UPDATE SET
  token_hash = excluded.token_hash,
  operation = excluded.operation,
  recovery_key_id = excluded.recovery_key_id,
  valid_until = excluded.valid_until`,
		permission.AccountID, permission.TokenHash, permission.Operation, permission.RecoveryKeyID,
		permission.ExpiresAt.UnixNano()); err != nil {
		return fmt.Errorf("store state permission: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit grant state permission: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return nil
}

// deleteStatePermission drops the account's open permission where its sessions
// are ended by the bridge.
func deleteStatePermission(ctx context.Context, tx *sql.Tx, accountID string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM managed_state_permissions WHERE account_id = ?`, accountID); err != nil {
		return fmt.Errorf("delete state permission: %w", err)
	}
	return nil
}

// permitManagedWrite spends the permission a managed write needs. A rollback of
// tx gives it back.
func (s *Store) permitManagedWrite(ctx context.Context, tx *sql.Tx, write StateWrite, head StateHead, tokenHash string) error {
	operation := write.permitOperation(head)
	if operation == "" {
		return nil
	}
	result, err := tx.ExecContext(ctx, `
DELETE FROM managed_state_permissions
WHERE account_id = ? AND token_hash = ? AND operation = ? AND recovery_key_id = ? AND valid_until > ?`,
		write.AccountID, tokenHash, operation, write.RecoveryKeyID, s.now().UnixNano())
	if err != nil {
		return fmt.Errorf("spend state permission: %w", err)
	}
	if err := requireOneRow(result, "spend state permission"); errors.Is(err, ErrNotFound) {
		return ErrStatePermissionRequired
	} else if err != nil {
		return err // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded; needs a fake driver.
	}
	return nil
}

// EndManagedSessions deletes every session of every managed account and every
// state permission, and returns the number of sessions. `serve` runs it before
// it listens: a database restored from a backup would accept the sessions of
// its time again. Self-hosted sessions stay.
func (s *Store) EndManagedSessions(ctx context.Context) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin end managed sessions: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	result, err := tx.ExecContext(ctx,
		`DELETE FROM sessions WHERE account_id IN (SELECT id FROM accounts WHERE mode = 'managed')`)
	if err != nil {
		return 0, fmt.Errorf("delete managed sessions: %w", err)
	}
	ended, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count deleted managed sessions: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded; needs a fake driver.
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM managed_state_permissions`); err != nil {
		return 0, fmt.Errorf("delete state permissions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit end managed sessions: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return ended, nil
}

// permitOperation names the permission a managed write needs, "" for none. A
// write that brings the outstanding entry back needs none for what it holds up
// to that entry, be it a phrase change or, in a start-over, another scope: the
// managed service remembers a state that contains it.
func (w StateWrite) permitOperation(head StateHead) string {
	remembered := int64(-1)
	switch {
	case w.returnsExpectedEntry(head):
		remembered = head.ExpectedEntry.Seq
	case w.StartOver:
		return PermitStartOver
	}
	for _, entry := range w.Entries {
		if entry.CosigHex != "" && entry.Seq > remembered {
			return PermitPhraseChange
		}
	}
	return ""
}

func (w StateWrite) returnsExpectedEntry(head StateHead) bool {
	return head.ExpectedEntry != nil && w.contains(*head.ExpectedEntry)
}

func (w StateWrite) contains(named models.RegistryHead) bool {
	for _, entry := range w.Entries {
		if entry.Seq == named.Seq && entry.EntryHashHex == named.EntryHashHex {
			return true
		}
	}
	return false
}

// settleExpectedEntry runs before a managed write's rows change: the write
// answers the outstanding entry (StateWrite.BringsExpectedEntry), and a
// start-over also keeps the names it is about to replace. An outstanding entry
// that the new chain contains is not one of them: were it lost once more, a
// mint would have to miss it.
func settleExpectedEntry(ctx context.Context, tx *sql.Tx, write StateWrite, head StateHead) error {
	if write.StartOver {
		if _, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO replaced_registry_entries (account_id, entry_hash)
SELECT account_id, entry_hash FROM device_registry_entries WHERE account_id = ?1
UNION SELECT account_id, entry_hash FROM managed_expected_entries WHERE account_id = ?1 AND NOT ?2`,
			write.AccountID, write.returnsExpectedEntry(head)); err != nil {
			return fmt.Errorf("keep replaced registry entries: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM managed_expected_entries WHERE account_id = ?`, write.AccountID); err != nil {
		return fmt.Errorf("settle expected registry entry: %w", err)
	}
	return nil
}

// requireNoExpectedEntry refuses a blob while a named entry is outstanding.
func requireNoExpectedEntry(ctx context.Context, tx *sql.Tx, accountID string) error {
	var outstanding bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM managed_expected_entries WHERE account_id = ?)`, accountID).Scan(&outstanding); err != nil {
		return fmt.Errorf("expected registry entry lookup: %w", err)
	}
	if outstanding {
		return ErrNamedEntryMissing
	}
	return nil
}
