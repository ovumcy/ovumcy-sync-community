package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// ErrSessionRevoked is returned by a step-up write when the caller's session
// no longer exists, while the account itself does.
var ErrSessionRevoked = errors.New("session_revoked")

// ErrPasswordChanged is returned by a step-up write whose ErrConflict is
// already taken by another refusal, when the password hash moved on since it
// was verified.
var ErrPasswordChanged = errors.New("password_changed")

// ErrTOTPStateChanged is returned by a step-up write when the account's TOTP
// enrollment is no longer the one its checks were decided under: a request
// judged with no code on an account without TOTP must not write after an
// enrollment on the same session has committed.
var ErrTOTPStateChanged = errors.New("totp_state_changed")

// stepUpState is the account row a step-up write re-reads inside its
// transaction.
type stepUpState struct {
	passwordHash string
	totpEnabled  bool
}

// liveSessionSQL is true while the caller's session row exists, has not
// expired at the store clock and, when an idle bound is set, was seen within
// it; its five parameters are liveWindow.args(tokenHash). An idle bound of
// zero disables the last clause.
const liveSessionSQL = `EXISTS (SELECT 1 FROM sessions WHERE account_id = accounts.id AND token_hash = ?
		   AND julianday(expires_at) > julianday(?)
		   AND (? <= 0 OR julianday(last_seen_at) + ? / 86400.0 > julianday(?)))`

// liveWindow is the instant and idle bound a session is judged live against.
type liveWindow struct {
	now  time.Time
	idle time.Duration
}

// args binds liveSessionSQL's five parameters for tokenHash.
func (w liveWindow) args(tokenHash string) []any {
	now := w.now.UTC().Format(time.RFC3339Nano)
	idleSeconds := w.idle.Seconds()
	return []any{tokenHash, now, idleSeconds, idleSeconds, now}
}

// readStepUpState reads the caller's account for a step-up write: ErrNotFound
// when the account is gone, ErrSessionRevoked when only the caller's session
// is (or it expired or went idle). The store's single connection makes this
// read and the write after it one atomic unit inside the transaction.
func readStepUpState(ctx context.Context, tx *sql.Tx, window liveWindow, accountID string, sessionTokenHash string) (stepUpState, error) {
	var state stepUpState
	var sessionLive bool
	err := tx.QueryRowContext(
		ctx,
		`SELECT password_hash, totp_enabled, `+liveSessionSQL+`
		 FROM accounts WHERE id = ?`,
		append(window.args(sessionTokenHash), accountID)...,
	).Scan(&state.passwordHash, &state.totpEnabled, &sessionLive)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return stepUpState{}, ErrNotFound
	case err != nil:
		return stepUpState{}, fmt.Errorf("step-up state lookup: %w", err)
	case !sessionLive:
		return stepUpState{}, ErrSessionRevoked
	}
	return state, nil
}

// requireStepUpState holds a step-up write to the state its re-authentication
// saw: the caller's session still exists, the password hash is still the one
// the password was verified against, and TOTP is enabled exactly when the
// request was judged as enrolled. A password change or reset, a TOTP
// enrollment, or a session revocation landing during the bcrypt compare makes
// the write refuse instead of running on a stale verification. ErrNotFound and
// ErrSessionRevoked as readStepUpState; ErrConflict when the hash moved on,
// ErrTOTPStateChanged when the enrollment flipped.
func requireStepUpState(
	ctx context.Context,
	tx *sql.Tx,
	window liveWindow,
	accountID string,
	verifiedHash string,
	verifiedTOTPEnabled bool,
	sessionTokenHash string,
) error {
	state, err := readStepUpState(ctx, tx, window, accountID, sessionTokenHash)
	switch {
	case err != nil:
		return err
	case state.passwordHash != verifiedHash:
		return ErrConflict
	case state.totpEnabled != verifiedTOTPEnabled:
		return ErrTOTPStateChanged
	}
	return nil
}

// requireLiveSession holds a session-authenticated write to its caller: the
// write runs only while the caller's session still exists and has not expired
// at now, so a request whose body arrived after a revocation (a password
// change or reset, a TOTP change, a device removal) or after the session's
// expiry changes nothing. ErrNotFound when the account is gone,
// ErrSessionRevoked when only the session is (or it expired). As in
// requireStepUpState, the single connection makes this read and the write
// after it one atomic unit.
func requireLiveSession(ctx context.Context, tx *sql.Tx, window liveWindow, accountID string, sessionTokenHash string) error {
	var sessionLive bool
	err := tx.QueryRowContext(
		ctx,
		`SELECT `+liveSessionSQL+`
		 FROM accounts WHERE id = ?`,
		append(window.args(sessionTokenHash), accountID)...,
	).Scan(&sessionLive)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return fmt.Errorf("session lookup: %w", err)
	case !sessionLive:
		return ErrSessionRevoked
	}
	return nil
}

// DeleteAccountForSession erases every row this server holds for accountID
// (deleteAccountRows) for a session-authenticated caller: the erase runs only
// while requireStepUpState holds, in the same transaction.
func (s *Store) DeleteAccountForSession(
	ctx context.Context,
	accountID string,
	verifiedHash string,
	verifiedTOTPEnabled bool,
	sessionTokenHash string,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete account: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := requireStepUpState(ctx, tx, s.liveWindow(), accountID, verifiedHash, verifiedTOTPEnabled, sessionTokenHash); err != nil {
		return err
	}
	if err := deleteAccountRows(ctx, tx, accountID, deleteAnyAccountSQL); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete account: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	s.CheckpointAfterErase(ctx)
	return nil
}

// UpsertRecoveryKeyPackageForSession is UpsertRecoveryKeyPackage for a
// session-authenticated caller: the overwrite runs only while
// requireStepUpState holds, in the same transaction.
func (s *Store) UpsertRecoveryKeyPackageForSession(
	ctx context.Context,
	recoveryKeyPackage models.RecoveryKeyPackage,
	verifiedHash string,
	verifiedTOTPEnabled bool,
	sessionTokenHash string,
) (models.RecoveryKeyPackage, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.RecoveryKeyPackage{}, fmt.Errorf("begin upsert recovery key package: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := requireStepUpState(ctx, tx, s.liveWindow(), recoveryKeyPackage.AccountID, verifiedHash, verifiedTOTPEnabled, sessionTokenHash); err != nil {
		return models.RecoveryKeyPackage{}, err
	}
	if err := requireNoRegistry(ctx, tx, recoveryKeyPackage.AccountID); err != nil {
		return models.RecoveryKeyPackage{}, err
	}
	stored, err := upsertRecoveryKeyPackage(ctx, tx, recoveryKeyPackage)
	if err != nil {
		return models.RecoveryKeyPackage{}, err
	}

	if err := tx.Commit(); err != nil {
		return models.RecoveryKeyPackage{}, fmt.Errorf("commit upsert recovery key package: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return stored, nil
}

// InsertRecoveryKeyPackageForSession stores a first wrapped recovery key for a
// session-authenticated caller that has no password to re-check (a managed
// account): it writes only while the caller's session exists
// (requireLiveSession) and never replaces a stored package — one already
// there, a concurrent first put's included, answers ErrConflict unless its
// content equals this one, which returns the stored row unwritten.
func (s *Store) InsertRecoveryKeyPackageForSession(
	ctx context.Context,
	recoveryKeyPackage models.RecoveryKeyPackage,
	sessionTokenHash string,
) (models.RecoveryKeyPackage, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.RecoveryKeyPackage{}, fmt.Errorf("begin insert recovery key package: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := requireLiveSession(ctx, tx, s.liveWindow(), recoveryKeyPackage.AccountID, sessionTokenHash); err != nil {
		return models.RecoveryKeyPackage{}, err
	}
	if err := requireNoRegistry(ctx, tx, recoveryKeyPackage.AccountID); err != nil {
		return models.RecoveryKeyPackage{}, err
	}
	stored, inserted, err := insertFirstRecoveryKeyPackageForSession(ctx, tx, recoveryKeyPackage, sessionTokenHash)
	if err != nil || !inserted {
		return stored, err
	}

	if err := tx.Commit(); err != nil {
		return models.RecoveryKeyPackage{}, fmt.Errorf("commit insert recovery key package: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return recoveryKeyPackage, nil
}

// insertFirstRecoveryKeyPackageForSession inserts a first package inside a
// transaction that already checked the caller's session. A stored package
// is never replaced: one equal to recoveryKeyPackage is returned unwritten
// (inserted false), another answers ErrConflict. With none stored, a package
// whose fingerprint differs from the one the session's mint bound
// (sessions.expected_phrase_fingerprint_hex) answers ErrRecoveryKeyConflict.
func insertFirstRecoveryKeyPackageForSession(
	ctx context.Context,
	tx *sql.Tx,
	recoveryKeyPackage models.RecoveryKeyPackage,
	sessionTokenHash string,
) (stored models.RecoveryKeyPackage, inserted bool, err error) {
	var expected sql.NullString
	if err := tx.QueryRowContext(
		ctx,
		`SELECT expected_phrase_fingerprint_hex FROM sessions WHERE account_id = ? AND token_hash = ?`,
		recoveryKeyPackage.AccountID,
		sessionTokenHash,
	).Scan(&expected); err != nil {
		return models.RecoveryKeyPackage{}, false, fmt.Errorf("session expected fingerprint lookup: %w", err) // codecov:ignore -- the session row was just seen live inside this transaction on the store's single connection; only a driver fault fails this read.
	}

	if !expected.Valid || expected.String == recoveryKeyPackage.PhraseFingerprintHex {
		result, err := tx.ExecContext(
			ctx,
			insertRecoveryKeyPackageSQL+`ON CONFLICT(account_id) DO NOTHING`,
			recoveryKeyPackageArgs(recoveryKeyPackage)...,
		)
		if err != nil {
			return models.RecoveryKeyPackage{}, false, fmt.Errorf("insert recovery key package: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return models.RecoveryKeyPackage{}, false, fmt.Errorf("insert recovery key package rows: %w", err) // codecov:ignore -- the SQLite driver reports RowsAffected from the completed exec and does not fail here.
		}
		if rows == 1 {
			return recoveryKeyPackage, true, nil
		}
	}

	stored, err = scanRecoveryKeyPackage(tx.QueryRowContext(ctx, selectRecoveryKeyPackageSQL, recoveryKeyPackage.AccountID))
	if errors.Is(err, ErrNotFound) {
		return models.RecoveryKeyPackage{}, false, ErrRecoveryKeyConflict
	}
	if err != nil {
		return models.RecoveryKeyPackage{}, false, err // codecov:ignore -- a read on the table this transaction just read or wrote on the store's single connection; only a driver fault fails it.
	}
	content := stored
	content.UpdatedAt = recoveryKeyPackage.UpdatedAt
	if content != recoveryKeyPackage {
		return models.RecoveryKeyPackage{}, false, ErrConflict
	}
	return stored, false, nil
}
