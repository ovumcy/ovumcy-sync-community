package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var ErrNotFound = errors.New("not_found")
var ErrConflict = errors.New("conflict")

// ErrStaleGeneration is returned by UpsertEncryptedBlob when the incoming
// generation is not strictly greater than the persisted generation. The CAS
// lives in the SQL statement; service code must surface this to the API as
// the public stale-generation error and never pre-check via GetEncryptedBlob
// (TOCTOU).
var ErrStaleGeneration = errors.New("stale_generation")

// ErrGenerationOutOfRange is returned by a blob write whose generation is
// above the ceiling without being the exact successor of a stored generation
// that is itself above it.
var ErrGenerationOutOfRange = errors.New("generation_out_of_range")

// ErrManagedAuthorizationRevoked is returned by
// CreateSessionForUnlapsedManagedAccount when the mint's authorization
// instant is not later than the account's newest stamped session revoke.
var ErrManagedAuthorizationRevoked = errors.New("managed_authorization_revoked")

// ErrRecoveryKeyConflict is returned by ReplaceManagedRecoveryKeyPackageExpecting
// when the stored package is not the expected one in every content column (or
// no package is stored), and by InsertManagedRecoveryKeyPackageIfAbsent when a
// package is stored. The decision lives in the writing statement (the UPDATE's
// WHERE, the INSERT's ON CONFLICT DO NOTHING); a caller's earlier read only
// supplies the expected value and never decides on its own (TOCTOU).
var ErrRecoveryKeyConflict = errors.New("recovery_key_conflict")

// ErrDeviceLimitReached is returned by AttachDeviceForSession when an account
// without a signed device registry is already at its device ceiling and the
// incoming device is not one it already owns. The
// ceiling is enforced inside the SQL statement; service code must surface this
// as the public too-many-devices error and never pre-check via
// CountDevicesForAccount (TOCTOU).
var ErrDeviceLimitReached = errors.New("device_limit_reached")

// ErrSessionDeviceBound is returned by AttachDeviceForSession when the calling
// session is already bound to a different device; the attach is rolled back.
var ErrSessionDeviceBound = errors.New("session_device_bound")

// ErrAccountLapsed is returned by UpsertManagedAccount when the managed
// account carries an entitlement-lapse marker: a mint never reverses a lapse.
// It also covers an id that turned self-hosted after the caller's mode check;
// the upsert leaves such a row untouched.
var ErrAccountLapsed = errors.New("account_lapsed")

// ErrStaleEntitlementSignal is returned by ApplyEntitlementSignal when a
// newer entitlement signal has already been applied to the account.
var ErrStaleEntitlementSignal = errors.New("stale_entitlement_signal")

// ErrInvalidEntitlementSignal is returned by ApplyEntitlementSignal for a
// signal without an AsOf or ReceivedAt instant: every signal is ordered by
// AsOf, the store never substitutes its own receive time, and ReceivedAt is
// the purge grace clock a lapse starts.
var ErrInvalidEntitlementSignal = errors.New("invalid_entitlement_signal")

// ErrTOTPPendingSecretChanged is returned by EnableTOTPAndRotateRecoveryCode
// when the pending TOTP secret is no longer the one the caller verified a code
// against (a concurrent StartEnrollment replaced it).
var ErrTOTPPendingSecretChanged = errors.New("totp_pending_secret_changed")

func (s *Store) CreateAccount(ctx context.Context, account models.Account) (models.Account, error) {
	if err := insertAccount(ctx, s.db, account); err != nil {
		return models.Account{}, err
	}
	return account, nil
}

// CreateAccountWithSession inserts the account and its first session in one
// transaction, so a failed session insert leaves no account that registration
// reported as failed. ErrConflict when the login is taken; nothing is stored.
func (s *Store) CreateAccountWithSession(ctx context.Context, account models.Account, session models.Session) error {
	return s.CreateAccountWithSessionCapped(ctx, account, session, 0)
}

// ErrAccountLimit: the self-hosted account count already equals the cap.
var ErrAccountLimit = errors.New("account_limit")

// CreateAccountWithSessionCapped is CreateAccountWithSession under an optional
// ceiling on self-hosted accounts (maxAccounts <= 0: none). The count and the
// insert are one statement, so concurrent registrations cannot overshoot;
// managed-mode accounts are not counted. ErrAccountLimit at the cap,
// ErrKeySetGone for a registration record without its key set; nothing stored.
func (s *Store) CreateAccountWithSessionCapped(ctx context.Context, account models.Account, session models.Session, maxAccounts int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin create account: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := requireStoredKeySet(ctx, tx, account.PasswordHash); err != nil {
		return err
	}
	if maxAccounts > 0 {
		if err := insertAccountUnderCap(ctx, tx, account, maxAccounts); err != nil {
			return err
		}
	} else if err := insertAccount(ctx, tx, account); err != nil {
		return err
	}
	if err := insertSession(ctx, tx, session); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit create account: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch.
	}
	return nil
}

type accountExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func insertAccount(ctx context.Context, execer accountExecer, account models.Account) error {
	_, err := execer.ExecContext(
		ctx,
		`INSERT INTO accounts (id, login, password_hash, recovery_code_hash, mode, premium_active, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		account.ID,
		account.Login,
		account.PasswordHash,
		account.RecoveryCodeHash,
		account.Mode,
		boolToInt(account.PremiumActive),
		account.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		if isUniqueConstraint(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert account: %w", err)
	}
	return nil
}

func insertAccountUnderCap(ctx context.Context, execer accountExecer, account models.Account, maxAccounts int) error {
	result, err := execer.ExecContext(
		ctx,
		`INSERT INTO accounts (id, login, password_hash, recovery_code_hash, mode, premium_active, created_at)
SELECT ?, ?, ?, ?, ?, ?, ?
WHERE (SELECT COUNT(1) FROM accounts WHERE mode <> 'managed') < ?`,
		account.ID,
		account.Login,
		account.PasswordHash,
		account.RecoveryCodeHash,
		account.Mode,
		boolToInt(account.PremiumActive),
		account.CreatedAt.UTC().Format(time.RFC3339Nano),
		maxAccounts,
	)
	if err != nil {
		if isUniqueConstraint(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert account: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("insert account: %w", err) // codecov:ignore -- the SQLite driver always reports a count.
	}
	if inserted == 0 {
		return ErrAccountLimit
	}
	return nil
}

// UpsertManagedAccount provisions or refreshes a mode=managed account. It
// never clears an entitlement lapse: on an existing account whose lapsed_at
// is set the conflict update is skipped (premium_active stays off) and
// ErrAccountLapsed is returned, so a delayed or retried mint can never
// reverse a lapse. Only an ordered reactivation (ApplyEntitlementSignal with
// Active) clears the marker; the next mint then restores premium_active.
// The INSERT branch never sets lapsed_at: the column defaults to NULL.
func (s *Store) UpsertManagedAccount(ctx context.Context, account models.Account) (models.Account, error) {
	result, err := s.db.ExecContext(
		ctx,
		`
INSERT INTO accounts (id, login, password_hash, recovery_code_hash, mode, premium_active, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
  login = excluded.login,
  password_hash = excluded.password_hash,
  mode = excluded.mode,
  premium_active = excluded.premium_active
WHERE accounts.lapsed_at IS NULL AND accounts.mode = 'managed'
`,
		account.ID,
		account.Login,
		account.PasswordHash,
		account.RecoveryCodeHash,
		account.Mode,
		boolToInt(account.PremiumActive),
		account.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		if isUniqueConstraint(err) {
			return models.Account{}, ErrConflict
		}
		return models.Account{}, fmt.Errorf("upsert managed account: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return models.Account{}, fmt.Errorf("upsert managed account rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return models.Account{}, ErrAccountLapsed
	}

	return account, nil
}

func (s *Store) FindAccountByLogin(ctx context.Context, login string) (models.Account, error) {
	row := s.db.QueryRowContext(
		ctx,
		`SELECT id, login, password_hash, recovery_code_hash, mode, premium_active, created_at, totp_secret_encrypted, totp_enabled, totp_last_used_step, bridge_state_writes FROM accounts WHERE login = ?`,
		login,
	)

	return scanAccount(row)
}

func (s *Store) FindAccountByID(ctx context.Context, accountID string) (models.Account, error) {
	row := s.db.QueryRowContext(
		ctx,
		`SELECT id, login, password_hash, recovery_code_hash, mode, premium_active, created_at, totp_secret_encrypted, totp_enabled, totp_last_used_step, bridge_state_writes FROM accounts WHERE id = ?`,
		accountID,
	)

	return scanAccount(row)
}

func (s *Store) UpdateAccountPasswordHash(ctx context.Context, accountID string, passwordHash string) error {
	result, err := s.db.ExecContext(
		ctx,
		`UPDATE accounts SET password_hash = ? WHERE id = ?`,
		passwordHash,
		accountID,
	)
	if err != nil {
		return fmt.Errorf("update account password: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("update account password rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrNotFound
	}

	return nil
}

// UpgradeAccountPasswordHash replaces the password hash only while it still
// equals verifiedHash, so a cost upgrade computed from a stale read can never
// overwrite a password changed in the meantime. ErrNotFound covers both a
// missing account and a hash that moved on.
func (s *Store) UpgradeAccountPasswordHash(
	ctx context.Context,
	accountID string,
	verifiedHash string,
	upgradedHash string,
) error {
	// A cost upgrade is not a credential change: a held reset bound to the
	// verified hash is carried over to the upgraded one in the same
	// transaction, so it is not voided (pending_password_resets.go).
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin upgrade account password hash: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	result, err := tx.ExecContext(
		ctx,
		`UPDATE accounts SET password_hash = ? WHERE id = ? AND password_hash = ?`,
		upgradedHash,
		accountID,
		verifiedHash,
	)
	if err != nil {
		return fmt.Errorf("upgrade account password hash: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("upgrade account password hash rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrNotFound
	}

	if err := rebindPendingResetToUpgradedHash(ctx, tx, accountID, verifiedHash); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit upgrade account password hash: %w", err) // codecov:ignore -- a commit failure after a successful in-tx write needs a fake driver, the same deviation as the RowsAffected branch above.
	}
	return nil
}

// ResetAccountCredentials completes a recovery-code reset in one transaction:
// it claims the reset token (consumeResetTokenSQL), sets the
// new password and recovery-code hashes, clears TOTP, and deletes the
// account's TOTP challenges, sessions and reset tokens. Any failure rolls all
// of it back, so the token stays usable for a retry and the old recovery code
// stays valid — the new one is never committed without being handed out.
// Returns the account id, or ErrNotFound when the token is unknown, consumed,
// expired, or its account no longer exists; ErrKeySetGone when passwordHash is a
// registration record without its key set.
func (s *Store) ResetAccountCredentials(
	ctx context.Context,
	tokenHash string,
	now time.Time,
	passwordHash string,
	recoveryCodeHash string,
) (string, error) {
	return s.resetAccountCredentials(ctx, tokenHash, now, passwordHash, recoveryCodeHash, true)
}

// ResetAccountCredentialsKeepingTOTP is ResetAccountCredentials for a reset
// that proved a current TOTP code: it rotates both hashes and runs the same
// deletes, but leaves TOTP enabled, and writes only while TOTP is still
// enabled (ErrNotFound otherwise, nothing committed). A TOTP disable deletes
// the account's reset tokens in its own transaction, so the claim already
// refuses one that landed since the code was verified.
func (s *Store) ResetAccountCredentialsKeepingTOTP(
	ctx context.Context,
	tokenHash string,
	now time.Time,
	passwordHash string,
	recoveryCodeHash string,
) (string, error) {
	return s.resetAccountCredentials(ctx, tokenHash, now, passwordHash, recoveryCodeHash, false)
}

func (s *Store) resetAccountCredentials(
	ctx context.Context,
	tokenHash string,
	now time.Time,
	passwordHash string,
	recoveryCodeHash string,
	clearTOTP bool,
) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin reset account credentials: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	nowFormatted := now.UTC().Format(time.RFC3339Nano)
	// Only the account id is used: the token row is deleted below in this
	// same transaction, so its timestamps are never read.
	var accountID, claimedHash, createdAt, expiresAt string
	if err := tx.QueryRowContext(
		ctx,
		consumeResetTokenSQL,
		nowFormatted,
		tokenHash,
		nowFormatted,
	).Scan(&accountID, &claimedHash, &createdAt, &expiresAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("consume password reset token: %w", err)
	}
	if err := requireStoredKeySet(ctx, tx, passwordHash); err != nil {
		return "", err
	}

	updateSQL := `UPDATE accounts
		 SET password_hash = ?, recovery_code_hash = ?,
		     totp_secret_encrypted = '', totp_enabled = 0, totp_last_used_step = 0
		 WHERE id = ?`
	if !clearTOTP {
		updateSQL = `UPDATE accounts
		 SET password_hash = ?, recovery_code_hash = ?
		 WHERE id = ? AND totp_enabled = 1`
	}
	result, err := tx.ExecContext(
		ctx,
		updateSQL,
		passwordHash,
		recoveryCodeHash,
		accountID,
	)
	if err != nil {
		return "", fmt.Errorf("update account password and recovery: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return "", fmt.Errorf("update account password and recovery rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return "", ErrNotFound
	}

	// A completed reset supersedes a held one.
	for _, table := range []string{"totp_challenges", "sessions", "password_reset_tokens", "pending_password_resets"} {
		if _, err := tx.ExecContext(
			ctx,
			`DELETE FROM `+table+` WHERE account_id = ?`, // #nosec G202 -- table ranges only over the fixed literal list above, never user input; account_id is bound as a placeholder
			accountID,
		); err != nil {
			return "", fmt.Errorf("delete %s on reset: %w", table, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit reset account credentials: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}

	return accountID, nil
}

// UpdateAccountRecoveryCodeHash rotates the recovery code hash and deletes the
// account's TOTP challenges, sessions and pending reset tokens in one
// transaction: what was obtained with the old code must not outlive the
// rotation, and a failed cleanup must not leave the hash rotated with the new
// code never handed out. No session is spared, the caller's included: one
// obtained with a leaked code cannot be told from the owner's.
//
// The write applies only while the stored recovery and password hashes are
// still the ones the caller read and verified against: a regeneration that
// read the account before a concurrent TOTP enable (or reset, or another
// regeneration) rotated the code, or before a password change, must not land
// a code issued on stale credentials. It also needs the caller's session
// (requireLiveSession). ErrPasswordChanged when the password hash moved,
// ErrConflict when only the recovery hash did, ErrSessionRevoked when the
// session is gone, ErrNotFound when the account is.
func (s *Store) UpdateAccountRecoveryCodeHash(
	ctx context.Context,
	accountID string,
	sessionTokenHash string,
	expectedHash string,
	expectedPasswordHash string,
	recoveryCodeHash string,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin update account recovery code: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := requireLiveSession(ctx, tx, s.liveWindow(), accountID, sessionTokenHash); err != nil {
		return err
	}

	result, err := tx.ExecContext(
		ctx,
		`UPDATE accounts SET recovery_code_hash = ?
		 WHERE id = ? AND recovery_code_hash = ? AND password_hash = ?`,
		recoveryCodeHash,
		accountID,
		expectedHash,
		expectedPasswordHash,
	)
	if err != nil {
		return fmt.Errorf("update account recovery code: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("update account recovery code rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		var passwordHash string
		if err := tx.QueryRowContext(ctx, `SELECT password_hash FROM accounts WHERE id = ?`, accountID).Scan(&passwordHash); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return fmt.Errorf("update account recovery code lookup: %w", err) // codecov:ignore -- the UPDATE above on the same table inside this transaction already succeeded, so a failure isolated to this SELECT needs a fake driver (same same-table-multi-step limitation as the RowsAffected/COMMIT deviations in fault_injection_test.go).
		}
		if passwordHash != expectedPasswordHash {
			return ErrPasswordChanged
		}
		return ErrConflict
	}

	for _, cleanup := range []string{
		`DELETE FROM totp_challenges WHERE account_id = ?`,
		`DELETE FROM sessions WHERE account_id = ?`,
		`DELETE FROM password_reset_tokens WHERE account_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, cleanup, accountID); err != nil {
			return fmt.Errorf("clean up on recovery code rotation: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit update account recovery code: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}

	return nil
}

// ChangeAccountPassword sets the new password hash and recovery code hash
// while the stored ones still equal verifiedHash and verifiedRecoveryHash,
// then deletes the account's TOTP challenges, every session except
// keepTokenHash, and pending reset tokens — all in one transaction, so a
// failure leaves the old password, the old recovery code and their sessions
// intact. The write also needs the caller's session (keepTokenHash) to still
// exist: a session revoked during the step-up — by a TOTP enrollment, say —
// must not set a password and then delete the owner's sessions. ErrNotFound
// when the account or the caller's session is gone (or expired at the store
// clock); ErrConflict when either
// hash moved on (a reset, another change, a regeneration, a TOTP enable);
// ErrKeySetGone when newHash is a registration record without its key set.
//
// A pending enrollment secret (TOTP still off) is cleared too: enrollment
// completion needs only a session, so a secret started under the old password
// would otherwise let any later session enable TOTP and take the recovery
// code it hands out.
func (s *Store) ChangeAccountPassword(
	ctx context.Context,
	accountID string,
	verifiedHash string,
	verifiedRecoveryHash string,
	newHash string,
	newRecoveryHash string,
	keepTokenHash string,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin change account password: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()
	window := s.liveWindow()

	if err := requireStoredKeySet(ctx, tx, newHash); err != nil {
		return err
	}
	result, err := tx.ExecContext(
		ctx,
		`UPDATE accounts SET password_hash = ?, recovery_code_hash = ?,
		     totp_secret_encrypted = CASE WHEN totp_enabled = 0 THEN '' ELSE totp_secret_encrypted END,
		     totp_last_used_step = CASE WHEN totp_enabled = 0 THEN 0 ELSE totp_last_used_step END
		 WHERE id = ? AND password_hash = ? AND recovery_code_hash = ?
		   AND `+liveSessionSQL,
		append(
			[]any{newHash, newRecoveryHash, accountID, verifiedHash, verifiedRecoveryHash},
			window.args(keepTokenHash)...,
		)...,
	)
	if err != nil {
		return fmt.Errorf("change account password: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("change account password rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		// A gone account or a session no longer live (revoked, expired or
		// idle) is ErrNotFound; a live session means a hash moved: a conflict.
		if err := requireLiveSession(ctx, tx, window, accountID, keepTokenHash); err != nil {
			if errors.Is(err, ErrSessionRevoked) || errors.Is(err, ErrNotFound) {
				return ErrNotFound
			}
			return fmt.Errorf("change account password session lookup: %w", err) // codecov:ignore -- the UPDATE above on these tables inside this transaction already succeeded, so a failure isolated to this SELECT needs a fake driver (same same-table-multi-step limitation as the RowsAffected/COMMIT deviations in fault_injection_test.go).
		}
		return ErrConflict
	}

	for _, cleanup := range []struct {
		query string
		args  []any
	}{
		{`DELETE FROM totp_challenges WHERE account_id = ?`, []any{accountID}},
		{`DELETE FROM sessions WHERE account_id = ? AND token_hash != ?`, []any{accountID, keepTokenHash}},
		{`DELETE FROM password_reset_tokens WHERE account_id = ?`, []any{accountID}},
	} {
		if _, err := tx.ExecContext(ctx, cleanup.query, cleanup.args...); err != nil {
			return fmt.Errorf("clean up on password change: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit change account password: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return nil
}

// DeleteManagedAccount erases accountID for the bridge purge: every row this
// server holds for it but the revoke tombstone (deleteAccountRows), in one
// transaction, and the account
// row goes only while mode = 'managed', so the bridge credential cannot erase a
// self-hosted account even if the caller's own mode check is wrong.
// ErrNotFound when the account is gone or not managed; nothing is erased then.
func (s *Store) DeleteManagedAccount(ctx context.Context, accountID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete account: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := deleteAccountRows(ctx, tx, accountID, deleteManagedAccountSQL); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete account: %w", err) // codecov:ignore -- on this store's single-connection sqlite (WAL, busy_timeout) a COMMIT whose statements all succeeded has no deterministically injectable in-process failure; needs a fake driver, the same deviation documented for DeleteLapsedManagedAccount's commit branch below.
	}

	s.CheckpointAfterErase(ctx)
	return nil
}

// CheckpointAfterErase folds the WAL into the main file and truncates it, so
// the erased rows' pages do not stay readable in -wal until a passive
// checkpoint gets to them. Best effort: the erase has committed, so a failed
// or blocked checkpoint never fails it; only the error's type is logged.
func (s *Store) CheckpointAfterErase(ctx context.Context) {
	var busy, walPages, checkpointedPages int
	err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`).Scan(&busy, &walPages, &checkpointedPages)
	if err != nil {
		logging.Failuref(ctx, "wal checkpoint after erase failed: %T", err)
	} else if busy != 0 {
		logging.Warnf("wal checkpoint after erase blocked by a concurrent connection")
	}
}

const (
	deleteAnyAccountSQL     = `DELETE FROM accounts WHERE id = ?`
	deleteManagedAccountSQL = `DELETE FROM accounts WHERE id = ? AND mode = 'managed'`
)

// accountChildTables is every table keyed by account_id: the one list every
// account erase clears. `accounts.id` cascades (ON DELETE CASCADE) to each of
// them already, so the explicit deletes are defense-in-depth against schema
// drift that keep the erased-rows contract legible without relying on cascade
// alone. TestAccountChildTablesCoverEveryAccountKeyedTable fails when a table
// keyed by account_id is missing here. managed_revoke_tombstones has no
// foreign key (its rows exist for ids with no account yet), so for it the
// explicit delete is the only one; keepRevokeTombstone then writes back the
// single row an erased managed account with a stamped revoke keeps.
var accountChildTables = [...]string{
	"sessions",
	"devices",
	"encrypted_blobs",
	"recovery_key_packages",
	"password_reset_tokens",
	"totp_challenges",
	"totp_failure_windows",
	"managed_revoke_tombstones",
	"pending_password_resets",
	"device_registry_entries",
	"epoch_key_deliveries",
	"recovery_packages_v2",
	"managed_expected_entries",
	"replaced_registry_entries",
	"managed_state_permissions",
	"backup_headers",
}

// deleteAccountChildRows deletes accountID's rows from every accountChildTables
// table inside the caller's transaction; the caller's final accounts-row
// delete decides whether they reach disk, and a miss there rolls them back.
func deleteAccountChildRows(ctx context.Context, tx *sql.Tx, accountID string) error {
	for _, table := range accountChildTables {
		if _, err := tx.ExecContext(
			ctx,
			`DELETE FROM `+table+` WHERE account_id = ?`, // #nosec G202 -- table ranges only over the fixed accountChildTables allowlist, never user input; account_id is bound as a placeholder
			accountID,
		); err != nil {
			return fmt.Errorf("delete account %s rows: %w", table, err)
		}
	}
	return nil
}

// deleteAccountRows erases every row this server holds for accountID inside
// the caller's transaction: the child rows, then the account row through
// accountDelete, keeping the revoke tombstone (keepRevokeTombstone).
// ErrNotFound when accountDelete removes no account row; the caller's
// rollback then restores the child rows.
func deleteAccountRows(ctx context.Context, tx *sql.Tx, accountID, accountDelete string) error {
	revokedAsOf, err := revokeStampBeforeErase(ctx, tx, accountID)
	if err != nil {
		return err
	}
	if err := deleteAccountChildRows(ctx, tx, accountID); err != nil {
		return err
	}

	result, err := tx.ExecContext(ctx, accountDelete, accountID)
	if err != nil {
		return fmt.Errorf("delete account row: %w", err) // codecov:ignore -- isolating this specific step needs "accounts" to exist for all 7 child-table deletes above to succeed, then vanish only for this one; dropping "accounts" wholesale instead fails the very first child delete (confirmed empirically: with foreign_keys=ON, SQLite rejects DML against a child table whose FK-referenced table is gone, even though the statement never touches the FK column), same as TestDeleteManagedAccountReturnsErrorAndRollsBackWhenAChildTableIsDropped. Needs a fake driver.
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete account row rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrNotFound
	}
	return keepRevokeTombstone(ctx, tx, accountID, revokedAsOf)
}

// revokeStampBeforeErase reads, before an erase, the newest stamped revoke of
// accountID when it is a managed account (revokedAsOfSQL), -1 when there is
// none or the account is absent or self-hosted.
func revokeStampBeforeErase(ctx context.Context, tx *sql.Tx, accountID string) (int64, error) {
	var revokedAsOf int64 = -1
	err := tx.QueryRowContext(
		ctx,
		`SELECT `+revokedAsOfSQL+` FROM accounts WHERE id = ? AND mode = 'managed'`,
		accountID,
	).Scan(&revokedAsOf)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return -1, fmt.Errorf("read revoke stamp before erase: %w", err)
	}
	return revokedAsOf, nil
}

// keepRevokeTombstone runs after an erase removed the account row: an erased
// managed account with a stamped revoke leaves exactly one row behind, a
// managed_revoke_tombstones row holding its id and the newest stamp, so a mint
// the managed service authorized at or before that revoke cannot recreate the
// account with a session.
func keepRevokeTombstone(ctx context.Context, tx *sql.Tx, accountID string, revokedAsOf int64) error {
	if revokedAsOf < 0 {
		return nil
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO managed_revoke_tombstones (account_id, revoked_as_of) VALUES (?, ?)`,
		accountID,
		revokedAsOf,
	); err != nil {
		return fmt.Errorf("keep revoke tombstone after erase: %w", err)
	}
	return nil
}

// DefaultLapsedAccountSweepLimit bounds how many candidate lapsed accounts
// ListLapsedManagedAccountIDs returns when the caller (the
// purge-lapsed-accounts CLI subcommand) does not request an explicit -limit.
// Mirrors the intent of ovumcy-managed's ListGuestAccountIDs default: an
// operator invocation with no flags must never attempt to load an unbounded
// candidate set in one call.
const DefaultLapsedAccountSweepLimit = 500

// SetAccountLapsed records accountID's entitlement lapse for the purge sweep
// (LapsedAccountSweepService): premium_active is cleared and lapsed_at is set
// to lapsedAt UNLESS a lapse is already recorded, in which case the
// already-stored lapsed_at is preserved (the COALESCE) rather than
// overwritten. This is what makes a replayed lapse signal idempotent without
// weakening the grace-period contract: repeating the signal can never push
// the sweep's grace deadline further out; only a reactivation
// (ApplyEntitlementSignal with Active, or ClearAccountLapse) resets the
// marker. The bridge path goes through ApplyEntitlementSignal, which orders
// the signal and revokes sessions in the same transaction.
//
// Scoped to mode = 'managed' so the bridge credential can never mark a
// self-hosted account lapsed even if the id collides — the same defense
// PurgeManagedAccount already applies to deletion. Returns ErrNotFound when
// accountID does not exist or is not a managed account (RowsAffected == 0);
// callers use this the same way DeleteManagedAccount's callers use ErrNotFound, to
// make the write idempotent for an account this server has never heard of.
func (s *Store) SetAccountLapsed(ctx context.Context, accountID string, lapsedAt time.Time) error {
	result, err := s.db.ExecContext(
		ctx,
		`UPDATE accounts SET premium_active = 0, lapsed_at = COALESCE(lapsed_at, ?) WHERE id = ? AND mode = 'managed'`,
		lapsedAt.UTC().Format(time.RFC3339Nano),
		accountID,
	)
	if err != nil {
		return fmt.Errorf("set account lapsed: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("set account lapsed rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrNotFound
	}

	return nil
}

// ClearAccountLapse retracts a previously recorded lapse marker WITHOUT
// touching premium_active or the signal ordering — the unordered primitive
// behind ApplyEntitlementSignal's reactivation branch. Turning premium back
// on and issuing a session remain the mint path's job (UpsertManagedAccount).
// Scoped to mode = 'managed' for the same reason as SetAccountLapsed.
// Clearing an already-clear marker is a no-op success. Returns ErrNotFound
// when accountID does not exist or is not a managed account.
func (s *Store) ClearAccountLapse(ctx context.Context, accountID string) error {
	result, err := s.db.ExecContext(
		ctx,
		`UPDATE accounts SET lapsed_at = NULL WHERE id = ? AND mode = 'managed'`,
		accountID,
	)
	if err != nil {
		return fmt.Errorf("clear account lapse: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("clear account lapse rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrNotFound
	}

	return nil
}

// EntitlementSignal is one lapse (Active false) or reactivation (Active
// true) report from the managed bridge. AsOf is the managed service's own
// observation instant. ReceivedAt is this server's clock: it becomes
// lapsed_at (the purge grace clock) and orders nothing. Both are required:
// a zero value is refused with ErrInvalidEntitlementSignal.
type EntitlementSignal struct {
	Active     bool
	AsOf       time.Time
	ReceivedAt time.Time
}

// ApplyEntitlementSignal applies signal to the managed account accountID in
// one transaction, ordered against every signal applied before it through
// accounts.entitlement_signal_as_of:
//
//   - A reactivation is applied only when its AsOf is strictly newer than
//     the stored point; it clears lapsed_at (premium_active returns with the
//     next mint).
//   - A lapse is applied unless its AsOf is strictly older than the stored
//     point — ties go to the lapse. It clears premium_active, records
//     lapsed_at (preserving one already recorded, so replay never extends
//     the grace period) and deletes every session the account holds.
//
// A stale signal returns ErrStaleEntitlementSignal and a signal without AsOf
// or ReceivedAt returns ErrInvalidEntitlementSignal; both change nothing. A retry of the
// reactivation that set the stored point is a no-op success. A lapse
// recorded without a stored point (pre-0011) is ordered by its lapsed_at.
// The stored point only moves forward. Returns ErrNotFound when accountID
// does not exist or is not a managed account.
func (s *Store) ApplyEntitlementSignal(ctx context.Context, accountID string, signal EntitlementSignal) error {
	if signal.AsOf.IsZero() || signal.ReceivedAt.IsZero() {
		return ErrInvalidEntitlementSignal
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin entitlement signal: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var mode string
	var stored sql.NullInt64
	var lapsedAt sql.NullString
	err = tx.QueryRowContext(
		ctx,
		`SELECT mode, entitlement_signal_as_of, lapsed_at FROM accounts WHERE id = ?`,
		accountID,
	).Scan(&mode, &stored, &lapsedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("read entitlement signal state: %w", err)
	}
	if mode != "managed" {
		return ErrNotFound
	}
	if !stored.Valid && lapsedAt.Valid {
		// A lapse recorded before signals carried an ordering point is
		// ordered by its own lapsed_at, so a stale reactivation cannot undo it.
		legacyLapse, err := parseStoredTime(lapsedAt.String)
		if err != nil {
			return fmt.Errorf("account lapsed_at: %w", err)
		}
		stored = sql.NullInt64{Int64: legacyLapse.UnixNano(), Valid: true}
	}

	orderAt := signal.AsOf.UnixNano()
	if stored.Valid {
		if signal.Active && orderAt == stored.Int64 && !lapsedAt.Valid {
			return nil // a retried reactivation that already applied
		}
		if signal.Active && orderAt <= stored.Int64 {
			return ErrStaleEntitlementSignal
		}
		if !signal.Active && orderAt < stored.Int64 {
			if lapsedAt.Valid {
				return nil // already lapsed by a newer signal
			}
			return ErrStaleEntitlementSignal
		}
	}

	if signal.Active {
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE accounts SET lapsed_at = NULL, entitlement_signal_as_of = ? WHERE id = ?`,
			orderAt,
			accountID,
		); err != nil {
			return fmt.Errorf("apply reactivation signal: %w", err)
		}
	} else {
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE accounts SET premium_active = 0, lapsed_at = COALESCE(lapsed_at, ?), entitlement_signal_as_of = ? WHERE id = ?`,
			signal.ReceivedAt.UTC().Format(time.RFC3339Nano),
			orderAt,
			accountID,
		); err != nil {
			return fmt.Errorf("apply lapse signal: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE account_id = ?`, accountID); err != nil {
			return fmt.Errorf("revoke lapsed account sessions: %w", err)
		}
		if err := deleteStatePermission(ctx, tx, accountID); err != nil {
			return err
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit entitlement signal: %w", err) // codecov:ignore -- on this store's single-connection sqlite (WAL, busy_timeout) a COMMIT whose statements all succeeded has no deterministically injectable in-process failure; needs a fake driver.
	}

	return nil
}

// GetAccountLapsedAt returns accountID's current lapsed_at marker, or nil
// when the account is not lapsed. There is no corresponding field on
// models.Account — lapsed_at is written and read only by the narrow
// lapse-cleanup call paths above and by tests asserting their contract,
// mirroring how password_reset_tokens.consumed_at has no Go struct field
// either. Returns ErrNotFound when accountID does not exist.
func (s *Store) GetAccountLapsedAt(ctx context.Context, accountID string) (*time.Time, error) {
	var lapsedAt sql.NullString
	err := s.db.QueryRowContext(
		ctx,
		`SELECT lapsed_at FROM accounts WHERE id = ?`,
		accountID,
	).Scan(&lapsedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get account lapsed_at: %w", err)
	}
	if !lapsedAt.Valid {
		return nil, nil
	}

	parsed, err := parseStoredTime(lapsedAt.String)
	if err != nil {
		return nil, fmt.Errorf("account lapsed_at: %w", err)
	}
	return &parsed, nil
}

// listLapsedManagedAccountsSQL filters and orders by exactly the migration
// 0013 index key, (julianday(lapsed_at), id), and repeats its partial
// predicate lapsed_at IS NOT NULL; changing one side without the other turns
// every page back into a full scan and sort. The bare >= term is what lets
// the cursor bound the seek from below (the planner does not seek on the OR
// or on a row-value compare over an expression); the zero cursor's empty
// LapsedAt reads as NULL and falls back to -1, below every readable julianday.
const listLapsedManagedAccountsSQL = `SELECT id, lapsed_at FROM accounts
		WHERE mode = 'managed' AND lapsed_at IS NOT NULL
		  AND julianday(lapsed_at) >= COALESCE(julianday(?2), -1)
		  AND (julianday(lapsed_at) > COALESCE(julianday(?2), -1) OR id > ?3)
		  AND julianday(lapsed_at) < julianday(?1)
		ORDER BY julianday(lapsed_at), id LIMIT ?4`

// LapsedCandidate is one row ListLapsedManagedAccountIDs returns. LapsedAt is
// the stored lapsed_at text, kept only so the candidate can be passed back as
// the next page's keyset cursor; callers never parse it.
type LapsedCandidate struct {
	ID       string
	LapsedAt string
}

// ListLapsedManagedAccountIDs returns up to limit managed accounts whose
// lapsed_at marker is set and strictly older than cutoff (lapsed_at <
// cutoff), ordered by (lapse instant, id) and starting strictly after the
// candidate after. The zero LapsedCandidate starts at the oldest lapse, and
// passing a page's last element pages forward: the keyset never revisits a
// row, so a caller that skips a candidate (dry run, raced reactivation,
// delete error) cannot be handed it again within one drain. A non-positive
// limit falls back to DefaultLapsedAccountSweepLimit. mode = 'managed' is an
// explicit defense-in-depth filter, not the only thing keeping self-hosted
// accounts out of this list — SetAccountLapsed's own WHERE clause means a
// self-hosted account's lapsed_at can never be non-NULL in the first place.
func (s *Store) ListLapsedManagedAccountIDs(ctx context.Context, cutoff time.Time, after LapsedCandidate, limit int) ([]LapsedCandidate, error) {
	if limit <= 0 {
		limit = DefaultLapsedAccountSweepLimit
	}

	rows, err := s.db.QueryContext(
		ctx,
		listLapsedManagedAccountsSQL,
		cutoff.UTC().Format(time.RFC3339Nano),
		after.LapsedAt,
		after.ID,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list lapsed managed account ids: %w", err)
	}
	defer func() { _ = rows.Close() }()

	candidates := make([]LapsedCandidate, 0)
	for rows.Next() {
		var candidate LapsedCandidate
		if err := rows.Scan(&candidate.ID, &candidate.LapsedAt); err != nil {
			return nil, fmt.Errorf("scan lapsed managed account id: %w", err)
		}
		candidates = append(candidates, candidate)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list lapsed managed account ids rows: %w", err) // codecov:ignore -- a mid-iteration step failure is not deterministically injectable in-process: a dropped table or pre-canceled context fails QueryContext first (covered), and row-shape corruption surfaces at rows.Scan (covered); needs a fake driver.
	}

	return candidates, nil
}

// DeleteLapsedManagedAccount erases accountID like DeleteManagedAccount —
// every row this server holds for it but the revoke tombstone, in one
// transaction — but ONLY when it
// is still a managed account whose lapsed_at marker is set and strictly
// older than cutoff at the moment the transaction runs. This is the
// delete-time entitlement re-check the lapse-cleanup design requires: a
// reactivation between the sweep's candidate listing (
// ListLapsedManagedAccountIDs) and this call clears lapsed_at
// (ApplyEntitlementSignal), which makes the final conditional DELETE affect
// zero rows, so the whole transaction rolls back — including the
// unconditional child-table deletes above, which then never reach disk — and
// the account (and its data) survives completely intact.
//
// Returns ErrNotFound both when the account no longer exists AND when it no
// longer qualifies (self-hosted, un-lapsed, or lapsed less than cutoff ago)
// — deliberately indistinguishable, since the caller's response to either is
// identical: skip it, it is not eligible for deletion right now.
//
// Unlike the other erases it does not checkpoint the WAL: the sweep erases
// a page of accounts and calls CheckpointAfterErase once for the page.
func (s *Store) DeleteLapsedManagedAccount(ctx context.Context, accountID string, cutoff time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete lapsed account: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	revokedAsOf, err := revokeStampBeforeErase(ctx, tx, accountID)
	if err != nil {
		return err
	}
	if err := deleteAccountChildRows(ctx, tx, accountID); err != nil {
		return err
	}

	result, err := tx.ExecContext(
		ctx,
		`DELETE FROM accounts WHERE id = ? AND mode = 'managed' AND lapsed_at IS NOT NULL AND julianday(lapsed_at) < julianday(?)`,
		accountID,
		cutoff.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("delete lapsed account row: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete lapsed account row rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrNotFound
	}
	if err := keepRevokeTombstone(ctx, tx, accountID, revokedAsOf); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete lapsed account: %w", err) // codecov:ignore -- on this store's single-connection sqlite (WAL, busy_timeout) a COMMIT whose statements all succeeded has no deterministically injectable in-process failure; needs a fake driver.
	}
	return nil
}

func (s *Store) CreateSession(ctx context.Context, session models.Session) (models.Session, error) {
	if err := insertSession(ctx, s.db, session); err != nil {
		return models.Session{}, err
	}
	return session, nil
}

func insertSession(ctx context.Context, execer accountExecer, session models.Session) error {
	if _, err := execer.ExecContext(
		ctx,
		`INSERT INTO sessions (id, account_id, token_hash, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		session.ID,
		session.AccountID,
		session.TokenHash,
		session.CreatedAt.UTC().Format(time.RFC3339Nano),
		session.LastSeenAt.UTC().Format(time.RFC3339Nano),
		session.ExpiresAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return fmt.Errorf("insert session: %w", err)
	}
	return nil
}

// ErrInvalidMaxSessions refuses a session mint whose per-account ceiling is
// not positive: a zero ceiling would revoke the session it just minted.
var ErrInvalidMaxSessions = errors.New("invalid_max_sessions")

// trimAccountSessionsSQL keeps the minted session plus the account's ?3
// newest live others (expired, idle past the ?5-second idle bound, or
// unreadable-expiry rows go first, as they authenticate nothing) and deletes
// the rest. The minted session is excluded by id, so a clock that stepped
// back can never make the fresh mint the one revoked.
const trimAccountSessionsSQL = `DELETE FROM sessions WHERE rowid IN (
	SELECT rowid FROM sessions WHERE account_id = ?1 AND id != ?2
	ORDER BY (julianday(expires_at) > julianday(?4)
	          AND (?5 <= 0 OR julianday(last_seen_at) + ?5 / 86400.0 > julianday(?4))) DESC,
	         julianday(created_at) DESC, rowid DESC
	LIMIT -1 OFFSET ?3)
RETURNING julianday(expires_at) > julianday(?4)
          AND (?5 <= 0 OR julianday(last_seen_at) + ?5 / 86400.0 > julianday(?4))`

// mintCappedSession runs insert (which inserts the session row or reports
// ErrNotFound) and revokes the account's oldest sessions past maxSessions in
// the same transaction, so concurrent mints serialize on the write lock and
// never leave more than maxSessions live.
func (s *Store) mintCappedSession(
	ctx context.Context,
	op string,
	session models.Session,
	maxSessions int,
	insert func(tx *sql.Tx) error,
) error {
	if maxSessions < 1 {
		return ErrInvalidMaxSessions
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin %s: %w", op, err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := insert(tx); err != nil {
		return err
	}
	// A sign-in is activity: record it on the account, which outlives the
	// session (the inactive-account retention sweep reads it).
	if err := touchAccountActivity(ctx, tx, session.AccountID, session.CreatedAt); err != nil {
		return err // codecov:ignore -- the update targets the accounts row the insert just referenced in the same transaction; failing it after a successful insert needs a fake driver, the same deviation as the trim below.
	}
	ended, err := deleteSessions(ctx, tx, trimAccountSessionsSQL, session.AccountID, session.ID, maxSessions-1, session.CreatedAt.UTC().Format(time.RFC3339Nano), s.sessionIdleTTL.Seconds())
	if err != nil {
		return fmt.Errorf("trim account sessions: %w", err) // codecov:ignore -- the trim deletes from the table the insert just wrote in the same transaction; failing it after a successful insert needs a fake driver, the same deviation as the COMMIT branch below.
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit %s: %w", op, err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	if ended > 0 {
		noteSessionsEnded(ctx, models.SessionsEnded{AccountID: session.AccountID, Reason: models.SessionsEndedByCap, Sessions: ended})
	}
	return nil
}

// CreateSessionForUnlapsedManagedAccount inserts a managed-bridge session only
// while the account is still a managed account with no entitlement lapse. A
// lapse that commits first makes it insert nothing (ErrNotFound); one that
// commits after deletes the session with the rest. Either way no session
// minted across a lapse survives it. A non-nil authorizedAt (the managed
// service's authorization instant) also requires it to be later than the
// newest stamped revoke (revokedAsOfSQL: the account's stamp, or a tombstone
// left by a revoke that arrived before the account existed), else
// ErrManagedAuthorizationRevoked: a revoke that commits first refuses a mint
// it outranks, one that commits after deletes the session. The account's
// oldest sessions past maxSessions are revoked in the same transaction. What
// the mint says about the account's registry is recorded there too
// (applyManagedMint), and the state it returns is read there: a read after the
// commit could fail with the session already live and its token never handed
// out.
func (s *Store) CreateSessionForUnlapsedManagedAccount(ctx context.Context, mint ManagedMint) (models.ManagedState, error) {
	session, authorizedAt := mint.Session, mint.AuthorizedAt
	var authorizedAtNanos any
	if authorizedAt != nil {
		authorizedAtNanos = authorizedAt.UnixNano()
	}
	var state models.ManagedState
	var cleared bool
	err := s.mintCappedSession(ctx, "insert session for unlapsed managed account", session, mint.MaxSessions, func(tx *sql.Tx) error {
		var expectedFingerprint any
		if session.ExpectedPhraseFingerprintHex != "" {
			expectedFingerprint = session.ExpectedPhraseFingerprintHex
		}
		result, err := tx.ExecContext(
			ctx,
			`INSERT INTO sessions (id, account_id, token_hash, created_at, last_seen_at, expires_at, expected_phrase_fingerprint_hex)
			 SELECT ?1, id, ?2, ?3, ?4, ?5, ?8 FROM accounts WHERE id = ?6 AND mode = 'managed' AND lapsed_at IS NULL
			   AND (?7 IS NULL OR `+revokedAsOfSQL+` < ?7)`,
			session.ID,
			session.TokenHash,
			session.CreatedAt.UTC().Format(time.RFC3339Nano),
			session.LastSeenAt.UTC().Format(time.RFC3339Nano),
			session.ExpiresAt.UTC().Format(time.RFC3339Nano),
			session.AccountID,
			authorizedAtNanos,
			expectedFingerprint,
		)
		if err != nil {
			return fmt.Errorf("insert session for unlapsed managed account: %w", err)
		}
		err = requireOneRow(result, "insert session for unlapsed managed account")
		if errors.Is(err, ErrNotFound) && authorizedAt != nil {
			return classifyRefusedManagedMint(ctx, tx, session.AccountID, authorizedAt.UnixNano())
		}
		if err != nil {
			return err
		}
		if state, err = applyManagedMint(ctx, tx, mint); err != nil {
			return err
		}
		cleared, err = clearDeviceLabels(ctx, tx, session.AccountID)
		return err
	})
	if err != nil {
		return models.ManagedState{}, err
	}
	if cleared {
		s.CheckpointAfterErase(ctx)
	}
	return state, nil
}

// revokedAsOfSQL is the newest stamped revoke for the accounts row in scope:
// the larger of its sessions_revoked_as_of and a tombstone for its id, -1
// when neither is set.
const revokedAsOfSQL = `max(COALESCE(accounts.sessions_revoked_as_of, -1),
	COALESCE((SELECT revoked_as_of FROM managed_revoke_tombstones WHERE account_id = accounts.id), -1))`

// classifyRefusedManagedMint tells a mint refused by a newer revoke stamp
// (ErrManagedAuthorizationRevoked) from one refused for an absent, lapsed or
// self-hosted account (ErrNotFound), read inside the refusing transaction.
func classifyRefusedManagedMint(ctx context.Context, tx *sql.Tx, accountID string, authorizedAtNanos int64) error {
	var revokedAsOf sql.NullInt64
	err := tx.QueryRowContext(
		ctx,
		`SELECT `+revokedAsOfSQL+` FROM accounts WHERE id = ? AND mode = 'managed' AND lapsed_at IS NULL`,
		accountID,
	).Scan(&revokedAsOf)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("classify refused managed mint: %w", err) // codecov:ignore -- a read on the accounts table the refused INSERT…SELECT just read in the same transaction; failing it needs a fake driver.
	}
	if revokedAsOf.Valid && revokedAsOf.Int64 >= authorizedAtNanos {
		return ErrManagedAuthorizationRevoked
	}
	return ErrNotFound // codecov:ignore -- the INSERT…SELECT refused a managed, unlapsed account whose stamp it does not outrank; unreachable inside one transaction.
}

// CreateSessionForVerifiedPassword inserts a password-only session only while
// the account's password hash still equals verifiedHash and TOTP is still
// off. A password change, reset or TOTP enrollment that commits first makes
// it insert nothing (ErrNotFound); one that commits after deletes the session
// with the rest. Either way no session minted from the old state survives.
// The account's oldest sessions past maxSessions are revoked in the same
// transaction.
func (s *Store) CreateSessionForVerifiedPassword(
	ctx context.Context,
	session models.Session,
	verifiedHash string,
	maxSessions int,
) error {
	return s.mintCappedSession(ctx, "insert session for verified password", session, maxSessions, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(
			ctx,
			`INSERT INTO sessions (id, account_id, token_hash, created_at, last_seen_at, expires_at)
			 SELECT ?, id, ?, ?, ?, ? FROM accounts WHERE id = ? AND password_hash = ? AND totp_enabled = 0`,
			session.ID,
			session.TokenHash,
			session.CreatedAt.UTC().Format(time.RFC3339Nano),
			session.LastSeenAt.UTC().Format(time.RFC3339Nano),
			session.ExpiresAt.UTC().Format(time.RFC3339Nano),
			session.AccountID,
			verifiedHash,
		)
		if err != nil {
			return fmt.Errorf("insert session for verified password: %w", err)
		}
		return requireOneRow(result, "insert session for verified password")
	})
}

// CreateTOTPChallengeForVerifiedPassword is the challenge counterpart of
// CreateSessionForVerifiedPassword: the login challenge is inserted only
// while the password hash still equals verifiedHash and TOTP is still on.
// The account's earlier challenges are deleted in the same transaction (the
// index on account_id is not unique), so concurrent issues leave exactly one
// live challenge, and a refused insert leaves the earlier ones untouched.
func (s *Store) CreateTOTPChallengeForVerifiedPassword(
	ctx context.Context,
	challenge models.TOTPChallenge,
	verifiedHash string,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin insert totp challenge: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if _, err := tx.ExecContext(
		ctx,
		`DELETE FROM totp_challenges WHERE account_id = ?`,
		challenge.AccountID,
	); err != nil {
		return fmt.Errorf("delete totp challenges for account: %w", err)
	}

	result, err := tx.ExecContext(
		ctx,
		`INSERT INTO totp_challenges (challenge_id_hash, account_id, created_at, expires_at)
		 SELECT ?, id, ?, ? FROM accounts WHERE id = ? AND password_hash = ? AND totp_enabled = 1`,
		challenge.ChallengeIDHash,
		challenge.CreatedAt.UTC().Format(time.RFC3339Nano),
		challenge.ExpiresAt.UTC().Format(time.RFC3339Nano),
		challenge.AccountID,
		verifiedHash,
	)
	if err != nil {
		return fmt.Errorf("insert totp challenge for verified password: %w", err)
	}
	if err := requireOneRow(result, "insert totp challenge for verified password"); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit insert totp challenge: %w", err) // codecov:ignore -- commit failure after successful statements in an immediate tx needs a fault driver; same class as the other store commit branches.
	}
	return nil
}

// ConsumeTOTPChallengeAndCreateSession deletes the challenge and inserts the
// session in one transaction. The delete must remove exactly one row, so two
// verifies racing on one challenge yield one session, and a password change
// or reset that already deleted the account's challenges yields none.
// ErrNotFound when the challenge is already gone, or already spent its
// maxFailedAttempts wrong codes: the delete matches only a challenge still
// under that ceiling, so an exhausted one whose best-effort burn failed mints
// nothing. The account's oldest sessions past maxSessions are revoked in the
// same transaction.
func (s *Store) ConsumeTOTPChallengeAndCreateSession(
	ctx context.Context,
	challengeIDHash string,
	session models.Session,
	maxSessions int,
	maxFailedAttempts int,
) error {
	return s.mintCappedSession(ctx, "consume totp challenge", session, maxSessions, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(
			ctx,
			`DELETE FROM totp_challenges WHERE challenge_id_hash = ? AND account_id = ? AND failed_attempts < ?`,
			challengeIDHash,
			session.AccountID,
			maxFailedAttempts,
		)
		if err != nil {
			return fmt.Errorf("consume totp challenge: %w", err)
		}
		if err := requireOneRow(result, "consume totp challenge"); err != nil {
			return err
		}

		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO sessions (id, account_id, token_hash, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
			session.ID,
			session.AccountID,
			session.TokenHash,
			session.CreatedAt.UTC().Format(time.RFC3339Nano),
			session.LastSeenAt.UTC().Format(time.RFC3339Nano),
			session.ExpiresAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return fmt.Errorf("insert session for totp challenge: %w", err)
		}
		return nil
	})
}

func requireOneRow(result sql.Result, op string) error {
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("%s rows: %w", op, err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) FindSessionByTokenHash(ctx context.Context, tokenHash string) (models.Session, error) {
	row := s.db.QueryRowContext(
		ctx,
		`SELECT id, account_id, token_hash, created_at, last_seen_at, expires_at FROM sessions WHERE token_hash = ?`,
		tokenHash,
	)

	return scanSession(row)
}

// TouchSession records lastSeenAt as the session's last authenticated use.
// A session already idle past the store's idle bound at lastSeenAt is not
// revived: the update matches nothing and reports ErrNotFound, as for a
// revoked session. last_seen_at only moves forward, so a racing request with
// an older instant cannot shorten the idle window.
func (s *Store) TouchSession(ctx context.Context, sessionID string, lastSeenAt time.Time) error {
	result, err := s.db.ExecContext(
		ctx,
		`UPDATE sessions SET last_seen_at = CASE
		     WHEN julianday(last_seen_at) < julianday(?1) THEN ?1 ELSE last_seen_at END
		 WHERE id = ?2
		   AND (?3 <= 0 OR julianday(last_seen_at) + ?3 / 86400.0 > julianday(?1))`,
		lastSeenAt.UTC().Format(time.RFC3339Nano),
		sessionID,
		s.sessionIdleTTL.Seconds(),
	)
	if err != nil {
		return fmt.Errorf("touch session: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("touch session rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrNotFound
	}

	// The session row is deleted once it expires; the account keeps the
	// instant for the inactive-account retention sweep.
	if _, err := s.db.ExecContext(ctx, touchAccountActivityBySessionSQL,
		lastSeenAt.UTC().Format(time.RFC3339Nano), sessionID); err != nil {
		return fmt.Errorf("touch account activity: %w", err)
	}

	return nil
}

// UpdateTOTPSecretAndEnabled writes the TOTP secret ciphertext alongside the
// totp_enabled flag in one statement, resetting totp_last_used_step to 0. It
// is the unconditional secret-write transition, now used only by tests:
// production disable goes through DisableTOTP, enrollment start through
// StorePendingTOTPSecret. Resetting the step here is deliberate and
// safe — either the secret is brand new (any leftover step from a prior secret
// must not reject the new secret's first verify) or the secret is gone (no
// code can verify against it). The enable transition does NOT go through here;
// it uses EnableTOTPAndRotateRecoveryCode, which preserves the step claimed by the verifying
// code so that same code cannot be replayed inside its two-step window.
func (s *Store) UpdateTOTPSecretAndEnabled(
	ctx context.Context,
	accountID string,
	encryptedSecret string,
	enabled bool,
) error {
	result, err := s.db.ExecContext(
		ctx,
		`UPDATE accounts SET totp_secret_encrypted = ?, totp_enabled = ?, totp_last_used_step = 0 WHERE id = ?`,
		encryptedSecret,
		boolToInt(enabled),
		accountID,
	)
	if err != nil {
		return fmt.Errorf("update totp secret: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("update totp secret rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrNotFound
	}

	return nil
}

// DisableTOTP clears the TOTP secret, deletes the account's login challenges
// and reset tokens, and revokes every session in one transaction. The clear applies only while
// the password hash and the enabled secret are still the ones the caller
// verified: a password change/reset or a disable-and-re-enroll that commits
// first makes it change nothing (ErrConflict), and so does a revocation of the
// caller's session (requireLiveSession: ErrSessionRevoked). ErrNotFound when
// the account is gone. A failed cleanup rolls the clear back, so TOTP stays on
// and a retry redoes all of it.
func (s *Store) DisableTOTP(
	ctx context.Context,
	accountID string,
	sessionTokenHash string,
	verifiedPasswordHash string,
	verifiedSecretEncrypted string,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin disable totp: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := requireLiveSession(ctx, tx, s.liveWindow(), accountID, sessionTokenHash); err != nil {
		return err
	}

	result, err := tx.ExecContext(
		ctx,
		`UPDATE accounts SET totp_secret_encrypted = '', totp_enabled = 0, totp_last_used_step = 0
		 WHERE id = ? AND password_hash = ? AND totp_enabled = 1 AND totp_secret_encrypted = ?`,
		accountID,
		verifiedPasswordHash,
		verifiedSecretEncrypted,
	)
	if err != nil {
		return fmt.Errorf("disable totp: %w", err) // codecov:ignore -- the caller-session read on "accounts" inside this transaction already succeeded, so a failure isolated to this UPDATE needs a fake driver (same same-table-multi-step limitation as the RowsAffected/COMMIT deviations in fault_injection_test.go).
	}
	if err := requireOneRow(result, "disable totp"); err != nil {
		var one int
		if lookupErr := tx.QueryRowContext(ctx, `SELECT 1 FROM accounts WHERE id = ?`, accountID).Scan(&one); lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return ErrNotFound
			}
			return fmt.Errorf("disable totp account lookup: %w", lookupErr) // codecov:ignore -- the UPDATE above on "accounts" inside this transaction already succeeded, so a failure isolated to this SELECT needs a fake driver (same same-table-multi-step limitation as the RowsAffected/COMMIT deviations in fault_injection_test.go).
		}
		return ErrConflict
	}

	for _, cleanup := range []struct {
		query string
		what  string
	}{
		{`DELETE FROM totp_challenges WHERE account_id = ?`, "delete totp challenges on disable"},
		{`DELETE FROM sessions WHERE account_id = ?`, "delete all sessions on disable"},
		{`DELETE FROM password_reset_tokens WHERE account_id = ?`, "delete reset tokens on disable"},
	} {
		if _, err := tx.ExecContext(ctx, cleanup.query, accountID); err != nil {
			return fmt.Errorf("%s: %w", cleanup.what, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit disable totp: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return nil
}

// StorePendingTOTPSecret writes a fresh pending secret (totp_enabled stays 0,
// totp_last_used_step resets to 0) only while TOTP is still off: an enrollment
// start that read "disabled" before a concurrent verify committed must not
// switch the just-enabled factor back off. It also needs the caller's session
// and the password hash the start verified (readStepUpState): a start
// verified against the old password must not leave a secret behind a password
// change, which discards pending secrets. ErrConflict when TOTP is enabled,
// ErrPasswordChanged when the hash moved on, ErrSessionRevoked when the
// session is gone, ErrNotFound when the account is.
func (s *Store) StorePendingTOTPSecret(
	ctx context.Context,
	accountID string,
	verifiedPasswordHash string,
	sessionTokenHash string,
	encryptedSecret string,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin store pending totp secret: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	state, err := readStepUpState(ctx, tx, s.liveWindow(), accountID, sessionTokenHash)
	if err != nil {
		return err
	}
	if state.passwordHash != verifiedPasswordHash {
		return ErrPasswordChanged
	}
	result, err := tx.ExecContext(
		ctx,
		`UPDATE accounts SET totp_secret_encrypted = ?, totp_last_used_step = 0
		 WHERE id = ? AND totp_enabled = 0`,
		encryptedSecret,
		accountID,
	)
	if err != nil {
		return fmt.Errorf("store pending totp secret: %w", err) // codecov:ignore -- readStepUpState just read "accounts" in this transaction, so failing only this UPDATE needs a fake driver (same same-table-multi-step limitation as the RowsAffected/COMMIT deviations in fault_injection_test.go).
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("store pending totp secret rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrConflict
	}
	// A new secret is a fresh guessing space: its lifetime guess count restarts
	// in this same transaction, so a new enrollment never inherits an
	// exhausted count and a failed reset cannot leave the new secret with the
	// old one's spent budget.
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_failure_windows WHERE account_id = ?`, accountID); err != nil {
		return fmt.Errorf("reset totp failures for pending secret: %w", err) // codecov:ignore -- the UPDATE just ran in this transaction, so failing only this DELETE needs a fake driver (same limitation as the surrounding branches).
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit store pending totp secret: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return nil
}

// DiscardPendingTOTPSecret clears a pending secret, but only while it is still
// the given ciphertext and TOTP is still off; otherwise it changes nothing and
// returns nil. It burns an enrollment whose code window is spent.
func (s *Store) DiscardPendingTOTPSecret(
	ctx context.Context,
	accountID string,
	encryptedSecret string,
) error {
	if _, err := s.db.ExecContext(
		ctx,
		`UPDATE accounts SET totp_secret_encrypted = '', totp_last_used_step = 0
		 WHERE id = ? AND totp_enabled = 0 AND totp_secret_encrypted = ?`,
		accountID,
		encryptedSecret,
	); err != nil {
		return fmt.Errorf("discard pending totp secret: %w", err)
	}
	return nil
}

// EnableTOTPAndRotateRecoveryCode is the enable transition at the end of
// CompleteEnrollment. In one transaction it flips totp_enabled on, replaces
// the recovery code hash, and deletes the account's pending reset tokens: a
// recovery code (or a reset token issued against it) from before enrollment
// would otherwise let a password holder clear TOTP through forgot/reset.
//
// totp_secret_encrypted and totp_last_used_step stay untouched: the verifying
// code has already been consumed via ClaimTOTPStep, so the claimed step MUST
// survive this write or the just-used enrollment code would be replayable
// against the login challenge and disable paths within its two-step
// window (RFC 6238 §5.2).
//
// Sessions other than keepSessionTokenHash are deleted in the same
// transaction, so a failure leaves nothing half-applied: the new recovery code
// is never committed without the caller receiving it.
//
// The update is guarded on totp_enabled = 0 AND on the pending ciphertext the
// caller verified: a concurrent enrollment that already enabled wins
// (ErrConflict), and a concurrent StartEnrollment that swapped in a new secret
// is not enabled unverified (ErrTOTPPendingSecretChanged). The caller's
// session must still exist (requireLiveSession): a revoked caller would
// otherwise rotate the recovery code into a response nobody can trust.
// ErrSessionRevoked when it is gone, ErrNotFound when the account is.
func (s *Store) EnableTOTPAndRotateRecoveryCode(
	ctx context.Context,
	accountID string,
	verifiedSecretEncrypted string,
	recoveryCodeHash string,
	keepSessionTokenHash string,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin enable totp: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := requireLiveSession(ctx, tx, s.liveWindow(), accountID, keepSessionTokenHash); err != nil {
		return err
	}

	result, err := tx.ExecContext(
		ctx,
		`UPDATE accounts SET totp_enabled = 1, recovery_code_hash = ?
		 WHERE id = ? AND totp_enabled = 0 AND totp_secret_encrypted = ?`,
		recoveryCodeHash,
		accountID,
		verifiedSecretEncrypted,
	)
	if err != nil {
		return fmt.Errorf("enable totp: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("enable totp rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		var enabled int
		if err := tx.QueryRowContext(
			ctx,
			`SELECT totp_enabled FROM accounts WHERE id = ?`,
			accountID,
		).Scan(&enabled); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return fmt.Errorf("enable totp lookup: %w", err) // codecov:ignore -- the UPDATE above on the same table inside this transaction already succeeded, so a failure isolated to this SELECT needs a fake driver (same same-table-multi-step limitation as the RowsAffected/COMMIT deviations in fault_injection_test.go).
		}
		if enabled != 0 {
			return ErrConflict
		}
		return ErrTOTPPendingSecretChanged
	}

	if _, err := tx.ExecContext(
		ctx,
		`DELETE FROM password_reset_tokens WHERE account_id = ?`,
		accountID,
	); err != nil {
		return fmt.Errorf("delete reset tokens on totp enable: %w", err)
	}

	if _, err := tx.ExecContext(
		ctx,
		`DELETE FROM sessions WHERE account_id = ? AND token_hash != ?`,
		accountID,
		keepSessionTokenHash,
	); err != nil {
		return fmt.Errorf("delete other sessions on totp enable: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit enable totp: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}

	return nil
}

// ClaimTOTPStep atomically advances totp_last_used_step to step iff it is
// strictly greater than the persisted value and the stored TOTP secret is
// still verifiedSecretEncrypted, the ciphertext the caller checked the code
// against. Returns true when the row was updated (the step is now consumed by
// this caller) and false for a replay, a concurrent loser, or a secret that
// moved on — a disable resets the step to 0 and a re-enroll swaps the secret,
// so a code verified against the old secret must not claim against the new
// state.
func (s *Store) ClaimTOTPStep(
	ctx context.Context,
	accountID string,
	verifiedSecretEncrypted string,
	step int64,
) (bool, error) {
	result, err := s.db.ExecContext(
		ctx,
		`UPDATE accounts SET totp_last_used_step = ?
		 WHERE id = ? AND totp_last_used_step < ? AND totp_secret_encrypted = ?`,
		step,
		accountID,
		step,
		verifiedSecretEncrypted,
	)
	if err != nil {
		return false, fmt.Errorf("claim totp step: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("claim totp step rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	return affected == 1, nil
}

// ReplaceTOTPSecretCiphertext swaps the stored TOTP secret ciphertext for
// newEncrypted, which must encrypt the same secret under another key, iff the
// row still holds oldEncrypted. Only the ciphertext column changes: the claimed
// step and the enabled state stay as they are. Returns false when the row moved
// on (a disable, a re-enrollment or a concurrent re-encryption).
func (s *Store) ReplaceTOTPSecretCiphertext(
	ctx context.Context,
	accountID string,
	oldEncrypted string,
	newEncrypted string,
) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin replace totp secret ciphertext: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	result, err := tx.ExecContext(
		ctx,
		`UPDATE accounts SET totp_secret_encrypted = ?
		 WHERE id = ? AND totp_secret_encrypted = ? AND totp_secret_encrypted <> ''`,
		newEncrypted,
		accountID,
		oldEncrypted,
	)
	if err != nil {
		return false, fmt.Errorf("replace totp secret ciphertext: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("replace totp secret ciphertext rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded; needs a fake driver, the same deviation documented for ClaimTOTPStep.
	}
	if affected != 1 {
		return false, nil
	}
	// The same secret under another key is not a credential change: a held
	// reset bound to the old ciphertext follows it, as on a hash upgrade.
	if err := rebindPendingResetToRewrittenSecret(ctx, tx, accountID, oldEncrypted); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit replace totp secret ciphertext: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return true, nil
}

func (s *Store) FindTOTPChallengeByHash(
	ctx context.Context,
	challengeIDHash string,
) (models.TOTPChallenge, error) {
	row := s.db.QueryRowContext(
		ctx,
		`SELECT challenge_id_hash, account_id, created_at, expires_at, failed_attempts FROM totp_challenges WHERE challenge_id_hash = ?`,
		challengeIDHash,
	)

	var challenge models.TOTPChallenge
	var createdAt string
	var expiresAt string
	if err := row.Scan(
		&challenge.ChallengeIDHash,
		&challenge.AccountID,
		&createdAt,
		&expiresAt,
		&challenge.FailedAttempts,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return models.TOTPChallenge{}, ErrNotFound
		}
		return models.TOTPChallenge{}, fmt.Errorf("scan totp challenge: %w", err)
	}
	var err error
	if challenge.CreatedAt, err = parseStoredTime(createdAt); err != nil {
		return models.TOTPChallenge{}, fmt.Errorf("totp challenge created_at: %w", err)
	}
	if challenge.ExpiresAt, err = parseStoredTime(expiresAt); err != nil {
		return models.TOTPChallenge{}, fmt.Errorf("totp challenge expires_at: %w", err)
	}
	return challenge, nil
}

// IncrementTOTPChallengeFailedAttempts atomically increments the per-row
// counter and returns the new value. Used by VerifyChallenge to enforce a
// finite number of guesses per challenge id so an attacker cannot brute-force
// the 6-digit code through the challenge's 5-minute lifetime.
//
// Returns ErrNotFound when the challenge no longer exists (e.g. already
// consumed or expired).
func (s *Store) IncrementTOTPChallengeFailedAttempts(
	ctx context.Context,
	challengeIDHash string,
) (int, error) {
	row := s.db.QueryRowContext(
		ctx,
		`UPDATE totp_challenges SET failed_attempts = failed_attempts + 1 WHERE challenge_id_hash = ? RETURNING failed_attempts`,
		challengeIDHash,
	)

	var failedAttempts int
	if err := row.Scan(&failedAttempts); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, fmt.Errorf("increment totp challenge attempts: %w", err)
	}
	return failedAttempts, nil
}

func (s *Store) DeleteTOTPChallengeByHash(
	ctx context.Context,
	challengeIDHash string,
) error {
	_, err := s.db.ExecContext(
		ctx,
		`DELETE FROM totp_challenges WHERE challenge_id_hash = ?`,
		challengeIDHash,
	)
	if err != nil {
		return fmt.Errorf("delete totp challenge: %w", err)
	}
	return nil
}

// ReservePendingEnrollmentTOTPAttempt takes one slot of the pending
// enrollment secret's lifetime budget, in a single-upsert reservation on the
// totp_failure_windows row (the way the test-only window reservation does), but nothing restarts the
// count: a start in the future (a clock step back) is clamped to now and the
// spent count is kept, so the step cannot grant more guesses. Only
// ResetTOTPFailures clears it.
func (s *Store) ReservePendingEnrollmentTOTPAttempt(
	ctx context.Context,
	accountID string,
	now time.Time,
	maxAttempts int,
) (reserved bool, err error) {
	var attempts int
	if err := s.db.QueryRowContext(
		ctx,
		`INSERT INTO totp_failure_windows (account_id, window_started_unix, failed_attempts)
VALUES (?1, ?2, 1)
ON CONFLICT(account_id) DO UPDATE SET
  window_started_unix = MIN(window_started_unix, ?2),
  failed_attempts = CASE WHEN failed_attempts <= ?3 THEN failed_attempts + 1 ELSE failed_attempts END
RETURNING failed_attempts`,
		accountID,
		now.UTC().Unix(),
		maxAttempts,
	).Scan(&attempts); err != nil {
		return false, fmt.Errorf("reserve pending enrollment totp attempt: %w", err)
	}
	return attempts <= maxAttempts, nil
}

// ReleasePendingEnrollmentTOTPAttempt gives one slot of the pending secret's
// lifetime budget back, for a guess whose code was correct but whose claim the
// store failed: the attempt checked nothing against the owner. It never moves
// a count that is empty or already past maxAttempts (a spent budget stays
// spent).
func (s *Store) ReleasePendingEnrollmentTOTPAttempt(
	ctx context.Context,
	accountID string,
	maxAttempts int,
) error {
	if _, err := s.db.ExecContext(
		ctx,
		`UPDATE totp_failure_windows SET failed_attempts = failed_attempts - 1
		 WHERE account_id = ? AND failed_attempts > 0 AND failed_attempts <= ?`,
		accountID,
		maxAttempts,
	); err != nil {
		return fmt.Errorf("release pending enrollment totp attempt: %w", err)
	}
	return nil
}

// ResetTOTPFailures clears the account's stored TOTP attempt count (the
// pending enrollment secret's lifetime budget).
func (s *Store) ResetTOTPFailures(ctx context.Context, accountID string) error {
	if _, err := s.db.ExecContext(
		ctx,
		`DELETE FROM totp_failure_windows WHERE account_id = ?`,
		accountID,
	); err != nil {
		return fmt.Errorf("reset totp failures: %w", err)
	}
	return nil
}

// UpsertPasswordResetToken stores the token only while the account's recovery
// code hash still equals verifiedRecoveryCodeHash, the one the caller checked
// the code against, and returns ErrNotFound otherwise. A rotation that lands
// between that check and this write therefore cannot leave a token issued
// against the old code behind.
func (s *Store) UpsertPasswordResetToken(
	ctx context.Context,
	resetToken models.PasswordResetToken,
	verifiedRecoveryCodeHash string,
) error {
	result, err := s.db.ExecContext(
		ctx,
		`
INSERT INTO password_reset_tokens (account_id, token_hash, created_at, expires_at, consumed_at)
SELECT id, ?, ?, ?, NULL FROM accounts WHERE id = ? AND recovery_code_hash = ?
ON CONFLICT(account_id) DO UPDATE SET
  token_hash = excluded.token_hash,
  created_at = excluded.created_at,
  expires_at = excluded.expires_at,
  consumed_at = NULL
`,
		resetToken.TokenHash,
		resetToken.CreatedAt.UTC().Format(time.RFC3339Nano),
		resetToken.ExpiresAt.UTC().Format(time.RFC3339Nano),
		resetToken.AccountID,
		verifiedRecoveryCodeHash,
	)
	if err != nil {
		return fmt.Errorf("upsert password reset token: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("upsert password reset token rows affected: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrNotFound
	}

	return nil
}

// consumeResetTokenSQL is the reset-token claim CAS, shared by
// ConsumePasswordResetToken and ResetAccountCredentials: it matches only an
// unconsumed, unexpired token, so the claim is the single source of truth for
// "is this reset token still actionable" — a caller may skip work for a token
// already dead (ResetTokenUsable), but must never treat a pre-check as
// permission: only this claim decides, or the race the CAS prevents reopens.
// Args: now, token hash, now.
//
// Stored instants are RFC3339Nano, which drops trailing zeros, so as text
// "…:05Z" sorts after "…:05.5Z": every instant compare in SQL goes through
// julianday() (millisecond precision), never the raw string.
const consumeResetTokenSQL = `UPDATE password_reset_tokens
	 SET consumed_at = ?
	 WHERE token_hash = ?
	   AND consumed_at IS NULL
	   AND julianday(expires_at) > julianday(?)
	 RETURNING account_id, token_hash, created_at, expires_at`

// ResetTokenUsable reports, read-only, whether the token is currently
// unconsumed and unexpired (the same predicate as consumeResetTokenSQL). It
// only lets a caller skip work for a token that is already dead; it never
// authorizes a reset, because the claim in ResetAccountCredentials stays the
// single decision (a token that is dead now cannot become live again).
func (s *Store) ResetTokenUsable(
	ctx context.Context,
	tokenHash string,
	now time.Time,
) (bool, error) {
	// The same read ResetPassword uses (ResetTokenAccountID), so the claim
	// predicate test pins both.
	_, err := s.ResetTokenAccountID(ctx, tokenHash, now)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// ConsumePasswordResetToken claims the matching token with consumeResetTokenSQL
// on its own, outside any transaction, and returns the claimed row;
// ErrNotFound when the token is unknown, already consumed, or expired.
// ResetPassword claims through ResetAccountCredentials instead, so the claim
// rolls back with the rest of the reset.
func (s *Store) ConsumePasswordResetToken(
	ctx context.Context,
	tokenHash string,
	now time.Time,
) (models.PasswordResetToken, error) {
	nowFormatted := now.UTC().Format(time.RFC3339Nano)
	row := s.db.QueryRowContext(
		ctx,
		consumeResetTokenSQL,
		nowFormatted,
		tokenHash,
		nowFormatted,
	)

	var resetToken models.PasswordResetToken
	var createdAt string
	var expiresAt string
	if err := row.Scan(
		&resetToken.AccountID,
		&resetToken.TokenHash,
		&createdAt,
		&expiresAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return models.PasswordResetToken{}, ErrNotFound
		}
		return models.PasswordResetToken{}, fmt.Errorf("scan password reset token: %w", err)
	}
	var err error
	if resetToken.CreatedAt, err = parseStoredTime(createdAt); err != nil {
		return models.PasswordResetToken{}, fmt.Errorf("password reset token created_at: %w", err)
	}
	if resetToken.ExpiresAt, err = parseStoredTime(expiresAt); err != nil {
		return models.PasswordResetToken{}, fmt.Errorf("password reset token expires_at: %w", err)
	}
	return resetToken, nil
}

func (s *Store) DeletePasswordResetTokensForAccount(
	ctx context.Context,
	accountID string,
) error {
	_, err := s.db.ExecContext(
		ctx,
		`DELETE FROM password_reset_tokens WHERE account_id = ?`,
		accountID,
	)
	if err != nil {
		return fmt.Errorf("delete password reset tokens: %w", err)
	}

	return nil
}

func (s *Store) DeleteSessionsForAccountExcept(ctx context.Context, accountID string, keepTokenHash string) error {
	_, err := s.db.ExecContext(
		ctx,
		`DELETE FROM sessions WHERE account_id = ? AND token_hash != ?`,
		accountID,
		keepTokenHash,
	)
	if err != nil {
		return fmt.Errorf("delete other sessions: %w", err)
	}

	return nil
}

func (s *Store) DeleteAllSessionsForAccount(ctx context.Context, accountID string) error {
	_, err := s.db.ExecContext(
		ctx,
		`DELETE FROM sessions WHERE account_id = ?`,
		accountID,
	)
	if err != nil {
		return fmt.Errorf("delete all sessions: %w", err)
	}

	return nil
}

// DeleteManagedAccountSessions deletes every session of accountID for the
// bridge session revoke, and only when the account is mode='managed': the
// mode predicate rides in the delete itself, so a self-hosted account whose id
// matches keeps its sessions whatever the caller checked. An absent account,
// a self-hosted one, and a managed one with no sessions all delete nothing and
// return nil alike, so the caller cannot tell them apart. Sessions and an open
// state permission only — the blob, devices, recovery-key package and lapse state stay as they are. A
// non-nil asOf (the managed service's revoke instant) is recorded in the same
// transaction as sessions_revoked_as_of, which never moves backwards, so a
// mint authorized at or before it is refused afterwards. For an id with no
// account row at all the stamp goes to managed_revoke_tombstones instead, so
// a mint that creates the account later is still ordered against it.
func (s *Store) DeleteManagedAccountSessions(ctx context.Context, accountID string, asOf *time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete managed account sessions: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if asOf != nil {
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE accounts SET sessions_revoked_as_of = max(COALESCE(sessions_revoked_as_of, ?2), ?2)
			 WHERE id = ?1 AND mode = 'managed'`,
			accountID,
			asOf.UnixNano(),
		); err != nil {
			return fmt.Errorf("stamp managed session revoke: %w", err)
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO managed_revoke_tombstones (account_id, revoked_as_of)
			 SELECT ?1, ?2 WHERE NOT EXISTS (SELECT 1 FROM accounts WHERE id = ?1)
			 ON CONFLICT(account_id) DO UPDATE SET revoked_as_of = max(revoked_as_of, excluded.revoked_as_of)`,
			accountID,
			asOf.UnixNano(),
		); err != nil {
			return fmt.Errorf("stamp managed revoke tombstone: %w", err)
		}
	}
	if _, err := tx.ExecContext(
		ctx,
		`DELETE FROM sessions WHERE account_id = ? AND EXISTS (SELECT 1 FROM accounts WHERE id = ? AND mode = 'managed')`,
		accountID,
		accountID,
	); err != nil {
		return fmt.Errorf("delete managed account sessions: %w", err)
	}
	if err := deleteStatePermission(ctx, tx, accountID); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete managed account sessions: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return nil
}

// ReplaceManagedRecoveryKeyPackageExpecting stores recoveryKeyPackage for the
// bridge re-key only while its account exists with mode='managed' — checked in
// the write's own transaction, so a concurrent purge either runs first
// (ErrNotFound) or erases the new package with the account — and only when the
// stored package equals expected in every content column (algorithm, kdf, word
// count, wrap nonce, wrapped key, fingerprint; updated_at aside), checked by
// the writing UPDATE's own WHERE. An absent account and a self-hosted one
// both answer ErrNotFound and write nothing. No stored package, or another
// package, answers ErrRecoveryKeyConflict and writes nothing — except when
// the stored package already equals recoveryKeyPackage (the retry of a re-key
// that committed), which answers nil and writes nothing. There is no
// unconditional replace: it would let a re-sent older rotation restore a
// retired phrase.
func (s *Store) ReplaceManagedRecoveryKeyPackageExpecting(
	ctx context.Context,
	recoveryKeyPackage models.RecoveryKeyPackage,
	expected models.RecoveryKeyPackage,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin replace managed recovery key package: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var managed int
	err = tx.QueryRowContext(ctx,
		`SELECT 1 FROM accounts WHERE id = ? AND mode = 'managed'`,
		recoveryKeyPackage.AccountID,
	).Scan(&managed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("find managed account for recovery key: %w", err)
	}
	if err := requireNoRegistry(ctx, tx, recoveryKeyPackage.AccountID); err != nil {
		return err
	}
	if err := replaceRecoveryKeyPackageAtFingerprint(ctx, tx, recoveryKeyPackage, expected); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit replace managed recovery key package: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return nil
}

// InsertManagedRecoveryKeyPackageIfAbsent is the expect-absent form of
// ReplaceManagedRecoveryKeyPackageExpecting: the write commits only while no
// package is stored, decided by the INSERT's own ON CONFLICT DO NOTHING. A
// stored package answers ErrRecoveryKeyConflict and is left as it is, unless it
// already equals recoveryKeyPackage (the retry of a first put that committed),
// which answers nil. The managed-mode scope is ReplaceManagedRecoveryKeyPackageExpecting's.
func (s *Store) InsertManagedRecoveryKeyPackageIfAbsent(ctx context.Context, recoveryKeyPackage models.RecoveryKeyPackage) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin insert managed recovery key package: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var managed int
	err = tx.QueryRowContext(ctx,
		`SELECT 1 FROM accounts WHERE id = ? AND mode = 'managed'`,
		recoveryKeyPackage.AccountID,
	).Scan(&managed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("find managed account for recovery key: %w", err)
	}
	if err := requireNoRegistry(ctx, tx, recoveryKeyPackage.AccountID); err != nil {
		return err
	}

	args := recoveryKeyPackageArgs(recoveryKeyPackage)
	var identical int
	err = tx.QueryRowContext(ctx,
		`SELECT 1 FROM recovery_key_packages WHERE account_id = ?1
  AND (algorithm, kdf, mnemonic_word_count, wrap_nonce_hex, wrapped_master_key_hex, phrase_fingerprint_hex) = (?2, ?3, ?4, ?5, ?6, ?7)`,
		args[:7]...,
	).Scan(&identical)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("find identical managed recovery key package: %w", err)
	}

	result, err := tx.ExecContext(ctx, insertRecoveryKeyPackageSQL+`ON CONFLICT(account_id) DO NOTHING`, args...)
	if err != nil {
		return fmt.Errorf("insert managed recovery key package if absent: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("insert managed recovery key package rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrRecoveryKeyConflict
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit insert managed recovery key package: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return nil
}

// DeleteSessionByTokenHash deletes the session and returns the deleted row's
// account and instants. The row is gone by the time they are read, so an
// unreadable instant stays zero instead of failing a delete that happened.
func (s *Store) DeleteSessionByTokenHash(ctx context.Context, tokenHash string) (models.Session, error) {
	var session models.Session
	var lastSeenAt, expiresAt string
	if err := s.db.QueryRowContext(
		ctx,
		`DELETE FROM sessions WHERE token_hash = ? RETURNING account_id, last_seen_at, expires_at`,
		tokenHash,
	).Scan(&session.AccountID, &lastSeenAt, &expiresAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return models.Session{}, ErrNotFound
		}
		return models.Session{}, fmt.Errorf("delete session: %w", err)
	}
	session.LastSeenAt, _ = parseStoredTime(lastSeenAt)
	session.ExpiresAt, _ = parseStoredTime(expiresAt)
	return session, nil
}

// CountSelfHostedAccounts counts the accounts MAX_ACCOUNTS caps: every
// account but a managed-bridge mint, the same set insertAccountUnderCap counts.
func (s *Store) CountSelfHostedAccounts(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM accounts WHERE mode <> 'managed'`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count self-hosted accounts: %w", err) // codecov:ignore -- a COUNT on an open store fails only when the database itself does.
	}
	return count, nil
}

// CountSelfHostedAccountsInManagedNamespace counts non-managed accounts whose
// login sits in the reserved "managed:" namespace: rows a release before the
// reservation let a self-hosted client register. Only a count leaves the
// store, never a login.
func (s *Store) CountSelfHostedAccountsInManagedNamespace(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(
		ctx,
		`SELECT COUNT(1) FROM accounts WHERE mode <> 'managed' AND substr(lower(login), 1, 8) = 'managed:'`,
	).Scan(&count); err != nil {
		return 0, fmt.Errorf("count reserved-namespace accounts: %w", err)
	}

	return count, nil
}

// CountAccountsWithTOTPSecret counts accounts that hold an encrypted TOTP
// secret, a pending enrollment's included.
func (s *Store) CountAccountsWithTOTPSecret(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(
		ctx,
		`SELECT COUNT(1) FROM accounts WHERE totp_secret_encrypted <> ''`,
	).Scan(&count); err != nil {
		return 0, fmt.Errorf("count accounts with a TOTP secret: %w", err)
	}

	return count, nil
}

func (s *Store) CountDevicesForAccount(ctx context.Context, accountID string) (int, error) {
	var count int
	if err := s.db.QueryRowContext(
		ctx,
		`SELECT COUNT(1) FROM devices WHERE account_id = ?`,
		accountID,
	).Scan(&count); err != nil {
		return 0, fmt.Errorf("count devices: %w", err)
	}

	return count, nil
}

func (s *Store) FindDevice(ctx context.Context, accountID string, deviceID string) (models.Device, error) {
	row := s.db.QueryRowContext(
		ctx,
		`SELECT device_id, account_id, device_label, created_at, last_seen_at FROM devices WHERE account_id = ? AND device_id = ?`,
		accountID,
		deviceID,
	)

	return scanDevice(row)
}

// surplusDeviceRowsSQL selects, as a JSON array of rowids, the device rows a
// new device ?2 pushes out of account ?1 to fit under ?3 rows: the ones unused
// for longest, by the later of the last attach and the last request of a
// session bound to the row. It selects nothing for an account without a signed
// device registry, or when ?2 already has a row.
const surplusDeviceRowsSQL = `SELECT json_group_array(id) FROM (
	SELECT d.rowid AS id FROM devices d
	WHERE d.account_id = ?1
	  AND EXISTS (SELECT 1 FROM device_registry_entries WHERE account_id = ?1)
	  AND NOT EXISTS (SELECT 1 FROM devices WHERE account_id = ?1 AND device_id = ?2)
	ORDER BY max(
	           COALESCE(julianday(d.last_seen_at), 0),
	           COALESCE((SELECT max(julianday(s.last_seen_at)) FROM sessions s
	                     WHERE s.account_id = d.account_id AND s.device_id = d.device_id), 0)
	         ) DESC, d.rowid DESC
	LIMIT -1 OFFSET ?3 - 1)`

// dropSurplusDevices makes room for a new device of an account whose devices
// sign their own registry. There a device row only ties sessions to a device,
// so a full table must not stop a phone that recovers with the phrase. The
// sessions bound to a dropped row go with it: without the row the owner could
// no longer see that device or end its sessions. It reports whether it dropped
// a row and how many live sessions ended with it.
func dropSurplusDevices(ctx context.Context, tx *sql.Tx, window liveWindow, accountID, newDeviceID string, maxDevices int) (dropped bool, ended int, err error) {
	var surplus string
	if err := tx.QueryRowContext(ctx, surplusDeviceRowsSQL, accountID, newDeviceID, maxDevices).Scan(&surplus); err != nil {
		return false, 0, fmt.Errorf("select surplus devices: %w", err)
	}
	if surplus == "[]" {
		return false, 0, nil
	}
	ended, err = deleteSessions(
		ctx,
		tx,
		`DELETE FROM sessions WHERE account_id = ?1 AND device_id IN (
	SELECT device_id FROM devices WHERE account_id = ?1 AND rowid IN (SELECT value FROM json_each(?2)))`+endedSessionWasLiveSQL,
		accountID,
		surplus,
		window.now.UTC().Format(time.RFC3339Nano),
		window.idle.Seconds(),
	)
	if err != nil {
		return false, 0, fmt.Errorf("delete surplus device sessions: %w", err)
	}
	if _, err := tx.ExecContext(
		ctx,
		`DELETE FROM devices WHERE account_id = ?1 AND rowid IN (SELECT value FROM json_each(?2))`,
		accountID,
		surplus,
	); err != nil {
		return false, 0, fmt.Errorf("delete surplus devices: %w", err)
	}
	return true, ended, nil
}

type execer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// upsertDevice attaches a device, enforcing maxDevices inside the statement.
// The per-account ceiling is evaluated by the WHERE sub-select in the same
// statement that inserts, so concurrent attaches that all passed the same
// baseline cannot each add a row. Callers must not count devices and compare
// in service code — the TOCTOU window between read and write is exactly the
// race this predicate closes (the same reasoning as UpsertEncryptedBlob).
//
// Re-attaching a device the account already owns is always allowed: it renames
// and refreshes an existing row rather than consuming a new slot, so it stays
// permitted at the ceiling.
//
// Returns ErrDeviceLimitReached when the row is absent and the account is
// already at maxDevices (RowsAffected == 0); the caller should map this to its
// public too-many-devices error. It does not check the caller's session: the
// attach path is AttachDeviceForSession.
func upsertDevice(
	ctx context.Context,
	exec execer,
	device models.Device,
	maxDevices int,
) (models.Device, error) {
	// RETURNING hands back the stored row, so a re-attach reports the
	// original created_at (the upsert leaves it untouched) rather than the
	// caller's "now". No returned row means the ceiling refused the insert.
	row := exec.QueryRowContext(
		ctx,
		`
INSERT INTO devices (device_id, account_id, device_label, created_at, last_seen_at)
SELECT ?, ?, ?, ?, ?
WHERE EXISTS (SELECT 1 FROM devices WHERE account_id = ? AND device_id = ?)
   OR (SELECT COUNT(1) FROM devices WHERE account_id = ?) < ?
ON CONFLICT(account_id, device_id) DO UPDATE SET
  device_label = excluded.device_label,
  last_seen_at = excluded.last_seen_at
RETURNING device_id, account_id, device_label, created_at, last_seen_at
`,
		device.DeviceID,
		device.AccountID,
		device.DeviceLabel,
		device.CreatedAt.UTC().Format(time.RFC3339Nano),
		device.LastSeenAt.UTC().Format(time.RFC3339Nano),
		device.AccountID,
		device.DeviceID,
		device.AccountID,
		maxDevices,
	)

	stored, err := scanDevice(row)
	if errors.Is(err, ErrNotFound) {
		return models.Device{}, ErrDeviceLimitReached
	}
	if err != nil {
		return models.Device{}, fmt.Errorf("upsert device: %w", err)
	}

	return stored, nil
}

// ListDevicesForAccount returns every device attached to the account, oldest
// first. The query is account-scoped so one account can never enumerate
// another's devices.
func (s *Store) ListDevicesForAccount(ctx context.Context, accountID string) ([]models.Device, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT device_id, account_id, device_label, created_at, last_seen_at FROM devices WHERE account_id = ? ORDER BY julianday(created_at), rowid`,
		accountID,
	)
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	defer func() { _ = rows.Close() }()

	devices := make([]models.Device, 0)
	for rows.Next() {
		device, scanErr := scanDevice(rows)
		if scanErr != nil {
			return nil, scanErr // codecov:ignore -- every scanDevice destination is a plain string and SQLite's TEXT-affinity columns coerce any stored value (including BLOB) to string without a scan error, the same limitation TestScanAccountReturnsGenericErrorOnTypeMismatch documents for scanSession; not reachable via SQL-DML alone, needs a fake driver.
		}
		devices = append(devices, device)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list devices rows: %w", err) // codecov:ignore -- a mid-iteration step failure is not deterministically injectable in-process: a dropped table fails QueryContext first (covered), and row-shape corruption surfaces at rows.Scan (see scanErr above); needs a fake driver, the same deviation documented for ListLapsedManagedAccountIDs' rows.Err() branch.
	}

	return devices, nil
}

// AttachDeviceForSession binds the session identified by tokenHash to the
// device and upserts the device (upsertDevice's in-statement ceiling), in one
// transaction. An account with a signed device registry never meets the
// ceiling: its least recently used rows make room (dropSurplusDevices). A session binds once: when it is already bound to a different
// device the attach fails with ErrSessionDeviceBound before the device is
// created or refreshed. The bound-device check is the UPDATE ... RETURNING
// itself, so no concurrent attach can slip between a read and the write; a
// ceiling rejection rolls the bind back. Scoped by account, so a token hash
// never binds another account's session; a session that no longer exists
// (revoked while the body was in flight) or has expired at the store clock
// attaches nothing: ErrSessionRevoked.
func (s *Store) AttachDeviceForSession(
	ctx context.Context,
	device models.Device,
	maxDevices int,
	tokenHash string,
) (models.Device, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.Device{}, fmt.Errorf("begin attach device: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var boundDeviceID string
	err = tx.QueryRowContext(
		ctx,
		`UPDATE sessions SET device_id = COALESCE(device_id, ?1)
WHERE account_id = ?2 AND token_hash = ?3 AND julianday(expires_at) > julianday(?4)
  AND (?5 <= 0 OR julianday(last_seen_at) + ?5 / 86400.0 > julianday(?4))
RETURNING device_id`,
		device.DeviceID,
		device.AccountID,
		tokenHash,
		s.now().UTC().Format(time.RFC3339Nano),
		s.sessionIdleTTL.Seconds(),
	).Scan(&boundDeviceID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return models.Device{}, ErrSessionRevoked
	case err != nil:
		return models.Device{}, fmt.Errorf("bind session to device: %w", err)
	case boundDeviceID != device.DeviceID:
		return models.Device{}, ErrSessionDeviceBound
	}

	// The registry holds the device's name, encrypted.
	listed, err := hasRegistry(ctx, tx, device.AccountID)
	if err != nil {
		return models.Device{}, err
	}
	if listed {
		device.DeviceLabel = ""
	}

	dropped, ended, err := dropSurplusDevices(ctx, tx, s.liveWindow(), device.AccountID, device.DeviceID, maxDevices)
	if err != nil {
		return models.Device{}, err
	}
	attached, err := upsertDevice(ctx, tx, device, maxDevices)
	if err != nil {
		return models.Device{}, err
	}
	cleared, err := clearDeviceLabels(ctx, tx, device.AccountID)
	if err != nil {
		return models.Device{}, err
	}

	if err := tx.Commit(); err != nil {
		return models.Device{}, fmt.Errorf("commit attach device: %w", err) // codecov:ignore -- on this store's single-connection sqlite (WAL, busy_timeout) a COMMIT whose statements all succeeded has no deterministically injectable in-process failure; needs a fake driver, the same deviation documented for DeleteManagedAccount's commit branch.
	}
	if cleared {
		s.CheckpointAfterErase(ctx)
	}
	if dropped {
		noteSessionsEnded(ctx, models.SessionsEnded{AccountID: device.AccountID, Reason: models.SessionsEndedByDeviceRoom, Sessions: ended})
	}
	return attached, nil
}

// DeleteDevice removes one device from the account together with every
// session bound to it, in one transaction, so a removed device never leaves
// a live session behind. Both DELETEs are scoped by account_id and device_id
// (no IDOR). The caller's session must still exist (ErrSessionRevoked), and
// TOTP must still be enabled exactly when the removal was judged as enrolled
// (ErrTOTPStateChanged); only an enrolled removal re-checked the password, so
// only it also holds the hash (requireStepUpState, ErrConflict). Returns
// ErrNotFound when the account has no such device.
func (s *Store) DeleteDevice(
	ctx context.Context,
	accountID string,
	sessionTokenHash string,
	deviceID string,
	verifiedTOTPEnabled bool,
	verifiedHash string,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete device: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if verifiedTOTPEnabled {
		if err := requireStepUpState(ctx, tx, s.liveWindow(), accountID, verifiedHash, true, sessionTokenHash); err != nil {
			return err
		}
	} else {
		state, err := readStepUpState(ctx, tx, s.liveWindow(), accountID, sessionTokenHash)
		if err != nil {
			return err
		}
		if state.totpEnabled {
			return ErrTOTPStateChanged
		}
	}

	result, err := tx.ExecContext(
		ctx,
		`DELETE FROM devices WHERE account_id = ? AND device_id = ?`,
		accountID,
		deviceID,
	)
	if err != nil {
		return fmt.Errorf("delete device: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete device rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrNotFound
	}

	window := s.liveWindow()
	ended, err := deleteSessions(
		ctx,
		tx,
		`DELETE FROM sessions WHERE account_id = ?1 AND device_id = ?2`+endedSessionWasLiveSQL,
		accountID,
		deviceID,
		window.now.UTC().Format(time.RFC3339Nano),
		window.idle.Seconds(),
	)
	if err != nil {
		return fmt.Errorf("delete device sessions: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete device: %w", err) // codecov:ignore -- on this store's sqlite a COMMIT whose statements all succeeded has no deterministically injectable in-process failure; needs a fake driver, the same deviation documented for DeleteManagedAccount's commit branch.
	}

	noteSessionsEnded(ctx, models.SessionsEnded{AccountID: accountID, Reason: models.SessionsEndedByRemoval, Sessions: ended})
	return nil
}

func (s *Store) GetEncryptedBlob(ctx context.Context, accountID string) (models.EncryptedBlob, error) {
	row := s.db.QueryRowContext(
		ctx,
		`SELECT account_id, schema_version, generation, checksum_sha256, ciphertext, ciphertext_size, updated_at FROM encrypted_blobs WHERE account_id = ?`,
		accountID,
	)

	return scanBlob(row)
}

// UpsertEncryptedBlob inserts a new blob row or atomically advances an existing
// one when the incoming generation strictly exceeds the persisted generation.
// The "if newer" CAS lives in the WHERE clause of the ON CONFLICT DO UPDATE
// branch so that a concurrent loser (older or equal generation reaching the
// statement after a higher generation has already committed) is rejected as
// ErrStaleGeneration instead of overwriting fresher data. Callers must not
// pre-load existingBlob.Generation and compare in service code — the TOCTOU
// window between read and write reopens the race the CAS prevents.
//
// Returns ErrStaleGeneration when an existing row already has
// generation >= blob.Generation and <= generationCeiling (RowsAffected == 0
// on the conflict-update branch); the caller should map this to its public
// stale-generation error. The caller's session must still exist
// (requireLiveSession; ErrSessionRevoked, or ErrNotFound when the account is
// gone).
//
// A stored generation more than legacyRowMargin above generationCeiling (the
// caller's current write bound) is replaceable by any write: such a row
// predates the bound (v0.3.0
// accepted up to MaxInt64-2^32), and strict-greater alone would leave it
// unwritable until the clock passed it. The row is only ever replaced whole,
// never rewritten in place: clients seal the generation into the
// ciphertext's AAD, so editing it would make the stored blob undecryptable.
func (s *Store) UpsertEncryptedBlob(
	ctx context.Context,
	sessionTokenHash string,
	generationCeiling int64,
	blob models.EncryptedBlob,
) (models.EncryptedBlob, error) {
	return s.UpsertEncryptedBlobExpecting(ctx, sessionTokenHash, generationCeiling, blob, nil)
}

// UpsertEncryptedBlobExpecting is UpsertEncryptedBlob with an optional
// precondition: a non-nil expectedGeneration lets the write commit only when
// a stored row's generation equals it and the incoming generation still
// exceeds it (or the stored one is above generationCeiling), checked by the
// same statement that writes. Zero inserts only while no row is stored; a
// generation above generationCeiling is the exact-successor arm of
// advanceEncryptedBlobAboveCeiling. No stored row, a different stored
// generation, or no advance all return ErrStaleGeneration and change nothing.
// It writes only while the account has no signed device registry
// (ErrRegistryConflict): there a blob is stored through
// UpsertEncryptedBlobAtRegistry.
func (s *Store) UpsertEncryptedBlobExpecting(
	ctx context.Context,
	sessionTokenHash string,
	generationCeiling int64,
	blob models.EncryptedBlob,
	expectedGeneration *int64,
) (models.EncryptedBlob, error) {
	return s.UpsertEncryptedBlobAtRegistry(ctx, sessionTokenHash, "", generationCeiling, blob, expectedGeneration, "")
}

// UpsertEncryptedBlobAtRegistry is UpsertEncryptedBlobExpecting for a blob
// whose author was checked against the registry entry registryHashHex (empty
// for an account without a registry). When another entry is the newest by the
// time of the write, a device removed meanwhile included, it stores nothing:
// ErrRegistryConflict. So it does while the chain lacks the entry the managed
// service remembers: ErrNamedEntryMissing.
//
// expectedChecksumHex names the backup the write replaces. With a registry it
// is always compared, empty meaning that none is stored; without one an empty
// value is no condition. Another stored backup is ErrStaleGeneration.
//
// With a registry the header log gains blob.HeaderRecord in the same
// transaction (writeListedBlob).
func (s *Store) UpsertEncryptedBlobAtRegistry(
	ctx context.Context,
	sessionTokenHash string,
	registryHashHex string,
	generationCeiling int64,
	blob models.EncryptedBlob,
	expectedGeneration *int64,
	expectedChecksumHex string,
) (models.EncryptedBlob, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.EncryptedBlob{}, fmt.Errorf("begin upsert blob: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := requireLiveSession(ctx, tx, s.liveWindow(), blob.AccountID, sessionTokenHash); err != nil {
		return models.EncryptedBlob{}, err
	}
	newest, err := newestRegistryHash(ctx, tx, blob.AccountID)
	if err != nil {
		return models.EncryptedBlob{}, err
	}
	if newest != registryHashHex {
		return models.EncryptedBlob{}, ErrRegistryConflict
	}
	if err := requireNoExpectedEntry(ctx, tx, blob.AccountID); err != nil {
		return models.EncryptedBlob{}, err
	}
	if registryHashHex != "" || expectedChecksumHex != "" {
		if err := requireStoredChecksum(ctx, tx, blob.AccountID, expectedChecksumHex); err != nil {
			return models.EncryptedBlob{}, err
		}
	}
	writeBlob := writeEncryptedBlob
	if registryHashHex != "" {
		writeBlob = writeListedBlob
	}
	if err := writeBlob(ctx, tx, generationCeiling, blob, expectedGeneration); err != nil {
		return models.EncryptedBlob{}, err
	}
	cleared, err := clearDeviceLabels(ctx, tx, blob.AccountID)
	if err != nil {
		return models.EncryptedBlob{}, err
	}

	if err := tx.Commit(); err != nil {
		return models.EncryptedBlob{}, fmt.Errorf("commit upsert blob: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	if cleared {
		s.CheckpointAfterErase(ctx)
	}
	return blob, nil
}

// writeEncryptedBlob is the blob write of UpsertEncryptedBlobExpecting inside
// tx. A zero expectedGeneration means "no row stored yet": it inserts and
// never replaces. Zero rows written is ErrStaleGeneration. A generation above
// generationCeiling goes to advanceEncryptedBlobAboveCeiling.
func writeEncryptedBlob(
	ctx context.Context,
	tx *sql.Tx,
	generationCeiling int64,
	blob models.EncryptedBlob,
	expectedGeneration *int64,
) error {
	if blob.Generation > generationCeiling {
		return advanceEncryptedBlobAboveCeiling(ctx, tx, generationCeiling, blob, expectedGeneration)
	}
	updatedAt := blob.UpdatedAt.UTC().Format(time.RFC3339Nano)
	legacyFloor := LegacyRowFloor(generationCeiling)
	query := upsertEncryptedBlobSQL
	args := []any{
		blob.AccountID,
		blob.SchemaVersion,
		blob.Generation,
		blob.ChecksumSHA256,
		blob.Ciphertext,
		blob.CiphertextSize,
		updatedAt,
		updatedAt,
		legacyFloor,
	}
	switch {
	case expectedGeneration != nil && *expectedGeneration == 0:
		query = insertEncryptedBlobIfAbsentSQL
		args = args[:8]
	case expectedGeneration != nil:
		query = replaceEncryptedBlobAtGenerationSQL
		args = []any{
			blob.SchemaVersion,
			blob.Generation,
			blob.ChecksumSHA256,
			blob.Ciphertext,
			blob.CiphertextSize,
			updatedAt,
			blob.AccountID,
			*expectedGeneration,
			legacyFloor,
		}
	}
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("upsert blob: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("upsert blob rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); not reachable via the table-drop technique (ExecContext itself fails first, before RowsAffected is ever called) — see TestBlobAndRecoveryUpsertsReturnErrorWhenTablesAreDropped in fault_injection_test.go. Needs a fake driver.
	}
	if affected == 0 {
		return ErrStaleGeneration
	}
	return nil
}

// legacyRowMargin is how far above the caller's ceiling a stored generation
// must sit to count as a pre-upgrade row (v0.3.0 accepted up to
// MaxInt64-2^32) that any write may replace. A row a backward clock step left
// only a little above the moving ceiling keeps the strictly-greater rule, so
// the step cannot open it to an older write (SYNC-29 L11-2).
const legacyRowMargin = int64(365 * 24 * time.Hour / time.Millisecond)

// LegacyRowFloor is generationCeiling + legacyRowMargin, saturating: only a
// stored generation above it may be replaced by one that does not advance it.
func LegacyRowFloor(generationCeiling int64) int64 {
	if generationCeiling > math.MaxInt64-legacyRowMargin {
		return math.MaxInt64
	}
	return generationCeiling + legacyRowMargin
}

const insertEncryptedBlobIfAbsentSQL = `
INSERT INTO encrypted_blobs (account_id, schema_version, generation, checksum_sha256, ciphertext, ciphertext_size, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(account_id) DO NOTHING
`

const upsertEncryptedBlobSQL = `
INSERT INTO encrypted_blobs (account_id, schema_version, generation, checksum_sha256, ciphertext, ciphertext_size, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(account_id) DO UPDATE SET
  schema_version = excluded.schema_version,
  generation = excluded.generation,
  checksum_sha256 = excluded.checksum_sha256,
  ciphertext = excluded.ciphertext,
  ciphertext_size = excluded.ciphertext_size,
  updated_at = excluded.updated_at
WHERE excluded.generation > encrypted_blobs.generation
   OR encrypted_blobs.generation > ?
`

// replaceEncryptedBlobAtGenerationSQL's "generation < ?2" (the new
// generation) keeps the strictly-greater rule alongside the expected match;
// "generation > ?9" (LegacyRowFloor of the ceiling) waives only the advance
// for a pre-upgrade row, never the expected match.
const replaceEncryptedBlobAtGenerationSQL = `
UPDATE encrypted_blobs SET
  schema_version = ?1,
  generation = ?2,
  checksum_sha256 = ?3,
  ciphertext = ?4,
  ciphertext_size = ?5,
  updated_at = ?6
WHERE account_id = ?7 AND generation = ?8 AND (generation < ?2 OR generation > ?9)
`

// advanceEncryptedBlobAboveCeiling writes a generation above
// generationCeiling only as the exact successor of a stored generation that
// is itself above it (a pre-upgrade row): expectedGeneration must equal the
// stored generation and blob.Generation must be expectedGeneration + 1, both
// checked by the writing statement. A client whose anti-rollback floor sits
// on such a row can keep writing; nothing can move a row above the ceiling
// that was not already there. A different or missing stored row is
// ErrStaleGeneration; anything else is ErrGenerationOutOfRange.
func advanceEncryptedBlobAboveCeiling(
	ctx context.Context,
	tx *sql.Tx,
	generationCeiling int64,
	blob models.EncryptedBlob,
	expectedGeneration *int64,
) error {
	if expectedGeneration == nil || *expectedGeneration <= generationCeiling ||
		*expectedGeneration == math.MaxInt64 || blob.Generation != *expectedGeneration+1 {
		return ErrGenerationOutOfRange
	}
	result, err := tx.ExecContext(ctx, advanceEncryptedBlobAboveCeilingSQL,
		blob.SchemaVersion,
		blob.Generation,
		blob.ChecksumSHA256,
		blob.Ciphertext,
		blob.CiphertextSize,
		blob.UpdatedAt.UTC().Format(time.RFC3339Nano),
		blob.AccountID,
		*expectedGeneration,
		generationCeiling,
	)
	if err != nil {
		return fmt.Errorf("advance blob above ceiling: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("advance blob above ceiling rows: %w", err) // codecov:ignore -- same RowsAffected deviation as writeEncryptedBlob's.
	}
	if affected == 1 {
		return nil
	}
	return ErrStaleGeneration
}

// advanceEncryptedBlobAboveCeilingSQL: "generation > ?9" (the ceiling) is
// implied by ?8 > ceiling, checked before the statement runs, and repeated
// here so the predicate stands on its own.
const advanceEncryptedBlobAboveCeilingSQL = `
UPDATE encrypted_blobs SET
  schema_version = ?1,
  generation = ?2,
  checksum_sha256 = ?3,
  ciphertext = ?4,
  ciphertext_size = ?5,
  updated_at = ?6
WHERE account_id = ?7 AND generation = ?8 AND generation > ?9 AND ?2 = generation + 1
`

func (s *Store) GetRecoveryKeyPackage(
	ctx context.Context,
	accountID string,
) (models.RecoveryKeyPackage, error) {
	return scanRecoveryKeyPackage(s.db.QueryRowContext(ctx, selectRecoveryKeyPackageSQL, accountID))
}

const selectRecoveryKeyPackageSQL = `SELECT account_id, algorithm, kdf, mnemonic_word_count, wrap_nonce_hex, wrapped_master_key_hex, phrase_fingerprint_hex, updated_at
		 FROM recovery_key_packages
		 WHERE account_id = ?`

// insertRecoveryKeyPackageSQL is completed by an ON CONFLICT(account_id)
// clause: the upsert replaces, the managed first put does nothing.
const insertRecoveryKeyPackageSQL = `
INSERT INTO recovery_key_packages (
  account_id,
  algorithm,
  kdf,
  mnemonic_word_count,
  wrap_nonce_hex,
  wrapped_master_key_hex,
  phrase_fingerprint_hex,
  updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
`

const upsertRecoveryKeyPackageSQL = `ON CONFLICT(account_id) DO UPDATE SET
  algorithm = excluded.algorithm,
  kdf = excluded.kdf,
  mnemonic_word_count = excluded.mnemonic_word_count,
  wrap_nonce_hex = excluded.wrap_nonce_hex,
  wrapped_master_key_hex = excluded.wrapped_master_key_hex,
  phrase_fingerprint_hex = excluded.phrase_fingerprint_hex,
  updated_at = excluded.updated_at
`

// replaceRecoveryKeyPackageAtFingerprintSQL takes recoveryKeyPackageArgs and
// the expected package's content columns as ?9..?14.
const replaceRecoveryKeyPackageAtFingerprintSQL = `
UPDATE recovery_key_packages SET
  algorithm = ?2,
  kdf = ?3,
  mnemonic_word_count = ?4,
  wrap_nonce_hex = ?5,
  wrapped_master_key_hex = ?6,
  phrase_fingerprint_hex = ?7,
  updated_at = ?8
WHERE account_id = ?1
  AND (algorithm, kdf, mnemonic_word_count, wrap_nonce_hex, wrapped_master_key_hex, phrase_fingerprint_hex) = (?9, ?10, ?11, ?12, ?13, ?14)
`

// replaceRecoveryKeyPackageAtFingerprint is the write of
// ReplaceManagedRecoveryKeyPackageExpecting, run inside its transaction. The
// identical-package read only spares a committed re-key's retry the conflict;
// whether a differing package replaces the stored one is decided by the
// UPDATE's WHERE alone, which matches every content column of expected (the
// package the caller read), not the fingerprint only.
func replaceRecoveryKeyPackageAtFingerprint(
	ctx context.Context,
	tx *sql.Tx,
	recoveryKeyPackage models.RecoveryKeyPackage,
	expected models.RecoveryKeyPackage,
) error {
	if expected.AccountID != recoveryKeyPackage.AccountID {
		return fmt.Errorf("replace managed recovery key package: expected package belongs to another account")
	}
	args := recoveryKeyPackageArgs(recoveryKeyPackage)
	var identical int
	err := tx.QueryRowContext(ctx,
		`SELECT 1 FROM recovery_key_packages WHERE account_id = ?1
  AND (algorithm, kdf, mnemonic_word_count, wrap_nonce_hex, wrapped_master_key_hex, phrase_fingerprint_hex) = (?2, ?3, ?4, ?5, ?6, ?7)`,
		args[:7]...,
	).Scan(&identical)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("find identical managed recovery key package: %w", err)
	}

	result, err := tx.ExecContext(ctx, replaceRecoveryKeyPackageAtFingerprintSQL, append(args, recoveryKeyPackageArgs(expected)[1:7]...)...)
	if err != nil {
		return fmt.Errorf("replace managed recovery key package at fingerprint: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("replace managed recovery key package rows: %w", err) // codecov:ignore -- modernc sqlite's Result.RowsAffected cannot fail once Exec succeeded (value captured at exec time); needs a fake driver, the same deviation documented for UpsertEncryptedBlob's RowsAffected branch in fault_injection_test.go.
	}
	if affected == 0 {
		return ErrRecoveryKeyConflict
	}
	return nil
}

func recoveryKeyPackageArgs(recoveryKeyPackage models.RecoveryKeyPackage) []any {
	return []any{
		recoveryKeyPackage.AccountID,
		recoveryKeyPackage.Algorithm,
		recoveryKeyPackage.KDF,
		recoveryKeyPackage.MnemonicWordCount,
		recoveryKeyPackage.WrapNonceHex,
		recoveryKeyPackage.WrappedMasterKeyHex,
		recoveryKeyPackage.PhraseFingerprintHex,
		recoveryKeyPackage.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
}

func upsertRecoveryKeyPackage(
	ctx context.Context,
	execer interface {
		ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	},
	recoveryKeyPackage models.RecoveryKeyPackage,
) (models.RecoveryKeyPackage, error) {
	_, err := execer.ExecContext(
		ctx,
		insertRecoveryKeyPackageSQL+upsertRecoveryKeyPackageSQL,
		recoveryKeyPackageArgs(recoveryKeyPackage)...,
	)
	if err != nil {
		return models.RecoveryKeyPackage{}, fmt.Errorf("upsert recovery key package: %w", err)
	}

	return recoveryKeyPackage, nil
}

func scanAccount(row interface{ Scan(dest ...any) error }) (models.Account, error) {
	var account models.Account
	var createdAt string
	var premiumActive int
	var totpEnabled int
	if err := row.Scan(
		&account.ID,
		&account.Login,
		&account.PasswordHash,
		&account.RecoveryCodeHash,
		&account.Mode,
		&premiumActive,
		&createdAt,
		&account.TOTPSecretEncrypted,
		&totpEnabled,
		&account.TOTPLastUsedStep,
		&account.BridgeStateWrites,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return models.Account{}, ErrNotFound
		}
		return models.Account{}, fmt.Errorf("scan account: %w", err)
	}
	account.PremiumActive = premiumActive != 0
	account.TOTPEnabled = totpEnabled != 0
	var err error
	if account.CreatedAt, err = parseStoredTime(createdAt); err != nil {
		return models.Account{}, fmt.Errorf("account created_at: %w", err)
	}
	return account, nil
}

func scanSession(row interface{ Scan(dest ...any) error }) (models.Session, error) {
	var session models.Session
	var createdAt string
	var lastSeenAt string
	var expiresAt string
	if err := row.Scan(
		&session.ID,
		&session.AccountID,
		&session.TokenHash,
		&createdAt,
		&lastSeenAt,
		&expiresAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return models.Session{}, ErrNotFound
		}
		return models.Session{}, fmt.Errorf("scan session: %w", err)
	}
	var err error
	if session.CreatedAt, err = parseStoredTime(createdAt); err != nil {
		return models.Session{}, fmt.Errorf("session created_at: %w", err)
	}
	if session.LastSeenAt, err = parseStoredTime(lastSeenAt); err != nil {
		return models.Session{}, fmt.Errorf("session last_seen_at: %w", err)
	}
	if session.ExpiresAt, err = parseStoredTime(expiresAt); err != nil {
		return models.Session{}, fmt.Errorf("session expires_at: %w", err)
	}
	return session, nil
}

func scanDevice(row interface{ Scan(dest ...any) error }) (models.Device, error) {
	var device models.Device
	var createdAt string
	var lastSeenAt string
	if err := row.Scan(
		&device.DeviceID,
		&device.AccountID,
		&device.DeviceLabel,
		&createdAt,
		&lastSeenAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return models.Device{}, ErrNotFound
		}
		return models.Device{}, fmt.Errorf("scan device: %w", err)
	}
	var err error
	if device.CreatedAt, err = parseStoredTime(createdAt); err != nil {
		return models.Device{}, fmt.Errorf("device created_at: %w", err)
	}
	if device.LastSeenAt, err = parseStoredTime(lastSeenAt); err != nil {
		return models.Device{}, fmt.Errorf("device last_seen_at: %w", err)
	}
	return device, nil
}

func scanBlob(row interface{ Scan(dest ...any) error }) (models.EncryptedBlob, error) {
	var blob models.EncryptedBlob
	var updatedAt string
	if err := row.Scan(
		&blob.AccountID,
		&blob.SchemaVersion,
		&blob.Generation,
		&blob.ChecksumSHA256,
		&blob.Ciphertext,
		&blob.CiphertextSize,
		&updatedAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return models.EncryptedBlob{}, ErrNotFound
		}
		return models.EncryptedBlob{}, fmt.Errorf("scan blob: %w", err)
	}
	var err error
	if blob.UpdatedAt, err = parseStoredTime(updatedAt); err != nil {
		return models.EncryptedBlob{}, fmt.Errorf("blob updated_at: %w", err)
	}
	return blob, nil
}

func scanRecoveryKeyPackage(
	row interface{ Scan(dest ...any) error },
) (models.RecoveryKeyPackage, error) {
	var recoveryKeyPackage models.RecoveryKeyPackage
	var updatedAt string
	if err := row.Scan(
		&recoveryKeyPackage.AccountID,
		&recoveryKeyPackage.Algorithm,
		&recoveryKeyPackage.KDF,
		&recoveryKeyPackage.MnemonicWordCount,
		&recoveryKeyPackage.WrapNonceHex,
		&recoveryKeyPackage.WrappedMasterKeyHex,
		&recoveryKeyPackage.PhraseFingerprintHex,
		&updatedAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return models.RecoveryKeyPackage{}, ErrNotFound
		}
		return models.RecoveryKeyPackage{}, fmt.Errorf("scan recovery key package: %w", err)
	}
	var err error
	if recoveryKeyPackage.UpdatedAt, err = parseStoredTime(updatedAt); err != nil {
		return models.RecoveryKeyPackage{}, fmt.Errorf("recovery key package updated_at: %w", err)
	}
	return recoveryKeyPackage, nil
}

// DefaultExpiredRowsSweepLimit bounds one expired-rows delete statement when
// the caller does not pass an explicit positive limit, mirroring
// DefaultLapsedAccountSweepLimit: no trigger may attempt an unbounded delete
// in one call.
const DefaultExpiredRowsSweepLimit = 500

// The expired-rows sweep statements. Their predicate is the exact expression
// migration 0012 indexes, julianday(expires_at); changing one side without
// the other turns each batch back into a full scan.
const (
	deleteExpiredSessionsSQL            = `DELETE FROM sessions WHERE rowid IN (SELECT rowid FROM sessions WHERE julianday(expires_at) <= julianday(?) OR julianday(expires_at) IS NULL LIMIT ?)`
	deleteExpiredPasswordResetTokensSQL = `DELETE FROM password_reset_tokens WHERE rowid IN (SELECT rowid FROM password_reset_tokens WHERE julianday(expires_at) <= julianday(?) OR julianday(expires_at) IS NULL LIMIT ?)`
	deleteExpiredTOTPChallengesSQL      = `DELETE FROM totp_challenges WHERE rowid IN (SELECT rowid FROM totp_challenges WHERE julianday(expires_at) <= julianday(?) OR julianday(expires_at) IS NULL LIMIT ?)`
)

// DeleteExpiredSessions deletes up to limit sessions whose expires_at is at
// or before cutoff and reports how many rows were removed. Expiry is already
// enforced at use time (Authenticate rejects an expired session by the same
// clock) and is monotonic, so deleting an expired row can never race a valid
// use — this is data minimization of rows nothing can read again. A
// non-positive limit falls back to DefaultExpiredRowsSweepLimit; the
// subselect keeps the delete bounded without SQLite's optional DELETE...LIMIT
// build flag.
func (s *Store) DeleteExpiredSessions(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = DefaultExpiredRowsSweepLimit
	}
	result, err := s.db.ExecContext(
		ctx,
		deleteExpiredSessionsSQL,
		cutoff.UTC().Format(time.RFC3339Nano),
		limit,
	)
	if err != nil {
		return 0, fmt.Errorf("delete expired sessions: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("delete expired sessions rows affected: %w", err) // codecov:ignore -- modernc's driver always reports RowsAffected for a DELETE; failing this seam needs a fake driver, the same deviation documented for ListLapsedManagedAccountIDs' rows.Err() branch.
	}
	if s.sessionIdleTTL <= 0 || deleted >= int64(limit) {
		return deleted, nil
	}
	// Idle is as final as expiry: TouchSession never revives a row idle past
	// the bound, so a row idle at cutoff can never authenticate again.
	result, err = s.db.ExecContext(
		ctx,
		deleteIdleSessionsSQL,
		cutoff.UTC().Format(time.RFC3339Nano),
		s.sessionIdleTTL.Seconds(),
		int64(limit)-deleted,
	)
	if err != nil {
		return deleted, fmt.Errorf("delete idle sessions: %w", err) // codecov:ignore -- the expiry DELETE on the same table just succeeded on the same connection; failing only this one needs a fake driver.
	}
	idle, err := result.RowsAffected()
	if err != nil {
		return deleted, fmt.Errorf("delete idle sessions rows affected: %w", err) // codecov:ignore -- same fake-driver-only seam as the expiry delete above.
	}
	return deleted + idle, nil
}

// deleteIdleSessionsSQL removes sessions idle past the ?2-second bound at ?1.
// It is a separate statement so deleteExpiredSessionsSQL keeps the indexed
// predicate; the sessions table is bounded by MAX_SESSIONS_PER_ACCOUNT.
const deleteIdleSessionsSQL = `DELETE FROM sessions WHERE rowid IN (SELECT rowid FROM sessions WHERE julianday(last_seen_at) + ?2 / 86400.0 <= julianday(?1) LIMIT ?3)`

// DeleteExpiredPasswordResetTokens is DeleteExpiredSessions for
// password_reset_tokens: expired tokens stopped matching
// ConsumePasswordResetToken's CAS the moment they expired (consumed rows
// follow once their expiry passes), so the delete is equally race-free.
func (s *Store) DeleteExpiredPasswordResetTokens(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = DefaultExpiredRowsSweepLimit
	}
	result, err := s.db.ExecContext(
		ctx,
		deleteExpiredPasswordResetTokensSQL,
		cutoff.UTC().Format(time.RFC3339Nano),
		limit,
	)
	if err != nil {
		return 0, fmt.Errorf("delete expired password reset tokens: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("delete expired password reset tokens rows affected: %w", err) // codecov:ignore -- same fake-driver-only seam as DeleteExpiredSessions.
	}
	return deleted, nil
}

// DeleteExpiredTOTPChallenges is DeleteExpiredSessions for totp_challenges:
// challenge verification checks expires_at before any claim, so an expired
// challenge is dead the moment its deadline passes.
func (s *Store) DeleteExpiredTOTPChallenges(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = DefaultExpiredRowsSweepLimit
	}
	result, err := s.db.ExecContext(
		ctx,
		deleteExpiredTOTPChallengesSQL,
		cutoff.UTC().Format(time.RFC3339Nano),
		limit,
	)
	if err != nil {
		return 0, fmt.Errorf("delete expired totp challenges: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("delete expired totp challenges rows affected: %w", err) // codecov:ignore -- same fake-driver-only seam as DeleteExpiredSessions.
	}
	return deleted, nil
}

// deleteStaleRevokeTombstonesSQL scans the table: it holds only revokes of
// the last ManagedAuthorizationMaxAge for ids with no account (or kept beside
// one), small enough that an index would cost more than it saves.
const deleteStaleRevokeTombstonesSQL = `DELETE FROM managed_revoke_tombstones WHERE rowid IN (SELECT rowid FROM managed_revoke_tombstones WHERE revoked_as_of < ? LIMIT ?)`

// DeleteStaleRevokeTombstones deletes up to limit managed_revoke_tombstones
// rows whose stamp is before cutoff. The caller passes now minus the mint's
// authorized_at age bound, so a mint such a row would refuse is refused by
// the bound already and the row orders nothing.
func (s *Store) DeleteStaleRevokeTombstones(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = DefaultExpiredRowsSweepLimit
	}
	result, err := s.db.ExecContext(ctx, deleteStaleRevokeTombstonesSQL, cutoff.UnixNano(), limit)
	if err != nil {
		return 0, fmt.Errorf("delete stale revoke tombstones: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("delete stale revoke tombstones rows affected: %w", err) // codecov:ignore -- same fake-driver-only seam as DeleteExpiredSessions.
	}
	return deleted, nil
}

// parseStoredTime parses a timestamp this package previously persisted.
// Every write path formats time.RFC3339Nano; SQLite's own CURRENT_TIMESTAMP
// format is accepted as a defensive fallback for rows written by a different
// default. A value matching neither is corruption (for example a raw write
// into the database file) and surfaces as an error the calling scan wraps
// with its column context — an ordinary error return instead of a recovered
// panic that only names the method and path. Nothing logs such an error;
// only a recovered panic leaves a log line.
func parseStoredTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err == nil {
		return parsed, nil
	}

	parsed, err = time.Parse("2006-01-02 15:04:05", value)
	if err == nil {
		return parsed.UTC(), nil
	}

	return time.Time{}, fmt.Errorf("parse stored timestamp %q: %w", value, err)
}

// sqliteConstraintUnique is SQLITE_CONSTRAINT_UNIQUE (19 | (8 << 8)) — the
// extended result code SQLite reports for a UNIQUE-index violation.
const sqliteConstraintUnique = 2067

func isUniqueConstraint(err error) bool {
	var driverErr *sqlite.Error
	if errors.As(err, &driverErr) {
		return driverErr.Code() == sqliteConstraintUnique
	}
	// Fall back on SQLite's own stable error message for errors that arrive
	// re-wrapped without the driver type.
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// IsRowSpecificFailure reports whether err is particular to the one row a
// statement touched — a constraint violation, a datatype mismatch, a value too
// big — so the same statement on another row can still succeed. Everything
// else (busy, locked, read-only, I/O, full, corrupt, a closed store, a missing
// table, a cancelled context, an unknown error) is not, and callers that brake
// on repeated failures must keep counting it. The primary code is read from
// the extended code, so SQLITE_CONSTRAINT_* variants count too.
func IsRowSpecificFailure(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var driverErr *sqlite.Error
	if errors.As(err, &driverErr) {
		switch driverErr.Code() & 0xff {
		case sqlite3.SQLITE_CONSTRAINT, sqlite3.SQLITE_MISMATCH, sqlite3.SQLITE_TOOBIG:
			return true
		}
		return false
	}
	// Errors re-wrapped without the driver type keep SQLite's stable messages.
	message := err.Error()
	for _, fragment := range []string{
		"constraint failed",
		"datatype mismatch",
		"string or blob too big",
	} {
		if strings.Contains(message, fragment) {
			return true
		}
	}
	return false
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
