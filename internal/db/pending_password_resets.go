package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// PendingPasswordReset is a held recovery-code reset as a signed-in session of
// its account may see it: the times only, never a hash.
type PendingPasswordReset struct {
	RequestedAt time.Time
	EffectiveAt time.Time
}

// PendingPasswordResetOutcome is what ApplyDuePendingPasswordReset did.
type PendingPasswordResetOutcome int

const (
	// PendingPasswordResetNone: no row, or its time has not come.
	PendingPasswordResetNone PendingPasswordResetOutcome = iota
	// PendingPasswordResetApplied: the held credentials replaced the account's.
	PendingPasswordResetApplied
	// PendingPasswordResetVoided: the account's credentials moved since the
	// request, so the row was deleted and nothing was applied.
	PendingPasswordResetVoided
)

type rowQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// postureDigest binds a held reset to the credentials the account had when it
// was requested: a password change or reset, a recovery-code rotation, and a
// TOTP enable or disable each move one of its inputs, and a moved digest voids
// the held reset instead of applying it. Inputs are stored hashes and
// ciphertext; the digest is a SHA-256 of them, never a secret.
func postureDigest(passwordHash, recoveryCodeHash, totpSecretEncrypted string, totpEnabled bool) string {
	enabled := "0"
	if totpEnabled {
		enabled = "1"
	}
	sum := sha256.Sum256([]byte(passwordHash + "\x00" + recoveryCodeHash + "\x00" + totpSecretEncrypted + "\x00" + enabled))
	return hex.EncodeToString(sum[:])
}

// readAccountPosture returns the account's current posture digest and whether
// TOTP is enabled. ErrNotFound when the account is gone.
func readAccountPosture(ctx context.Context, q rowQueryer, accountID string) (string, bool, error) {
	var passwordHash, recoveryHash, secret string
	var enabled bool
	err := q.QueryRowContext(
		ctx,
		`SELECT password_hash, recovery_code_hash, totp_secret_encrypted, totp_enabled FROM accounts WHERE id = ?`,
		accountID,
	).Scan(&passwordHash, &recoveryHash, &secret, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, ErrNotFound
	}
	if err != nil {
		return "", false, fmt.Errorf("read account posture: %w", err)
	}
	return postureDigest(passwordHash, recoveryHash, secret, enabled), enabled, nil
}

// rebindPendingResetToUpgradedHash moves a held reset bound to the posture
// with previousPasswordHash onto the account's current posture, inside the
// caller's transaction, which has just replaced only the password hash (a
// bcrypt cost upgrade of the same password). A held reset bound to any other
// posture stays as it is, still void.
func rebindPendingResetToUpgradedHash(ctx context.Context, tx *sql.Tx, accountID string, previousPasswordHash string) error {
	var recoveryHash, secret string
	var enabled bool
	if err := tx.QueryRowContext(
		ctx,
		`SELECT recovery_code_hash, totp_secret_encrypted, totp_enabled FROM accounts WHERE id = ?`,
		accountID,
	).Scan(&recoveryHash, &secret, &enabled); err != nil {
		return fmt.Errorf("read posture for hash upgrade: %w", err) // codecov:ignore -- the caller's UPDATE of this row succeeded in the same transaction, so the row exists.
	}
	current, _, err := readAccountPosture(ctx, tx, accountID)
	if err != nil {
		return err // codecov:ignore -- same row, same transaction as the read above.
	}
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE pending_password_resets SET posture_digest = ? WHERE account_id = ? AND posture_digest = ?`,
		current,
		accountID,
		postureDigest(previousPasswordHash, recoveryHash, secret, enabled),
	); err != nil {
		return fmt.Errorf("rebind pending password reset: %w", err)
	}
	return nil
}

// rebindPendingResetToRewrittenSecret is rebindPendingResetToUpgradedHash for
// a TOTP secret re-encrypted under the current field key: the caller's
// transaction has just replaced only the ciphertext, previousEncrypted.
func rebindPendingResetToRewrittenSecret(ctx context.Context, tx *sql.Tx, accountID string, previousEncrypted string) error {
	var passwordHash, recoveryHash string
	var enabled bool
	if err := tx.QueryRowContext(
		ctx,
		`SELECT password_hash, recovery_code_hash, totp_enabled FROM accounts WHERE id = ?`,
		accountID,
	).Scan(&passwordHash, &recoveryHash, &enabled); err != nil {
		return fmt.Errorf("read posture for secret rewrite: %w", err) // codecov:ignore -- the caller's UPDATE of this row succeeded in the same transaction, so the row exists.
	}
	current, _, err := readAccountPosture(ctx, tx, accountID)
	if err != nil {
		return err // codecov:ignore -- same row, same transaction as the read above.
	}
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE pending_password_resets SET posture_digest = ? WHERE account_id = ? AND posture_digest = ?`,
		current,
		accountID,
		postureDigest(passwordHash, recoveryHash, previousEncrypted, enabled),
	); err != nil {
		return fmt.Errorf("rebind pending password reset: %w", err)
	}
	return nil
}

// ResetTokenAccountID returns the account of a reset token that is currently
// unconsumed and unexpired (the predicate of consumeResetTokenSQL), read-only.
// It lets the reset choose its branch from the account's TOTP state; the claim
// in the write still decides. ErrNotFound when the token is dead or unknown.
func (s *Store) ResetTokenAccountID(ctx context.Context, tokenHash string, now time.Time) (string, error) {
	var accountID string
	err := s.db.QueryRowContext(
		ctx,
		`SELECT account_id FROM password_reset_tokens
		 WHERE token_hash = ? AND consumed_at IS NULL
		   AND julianday(expires_at) > julianday(?)`,
		tokenHash,
		now.UTC().Format(time.RFC3339Nano),
	).Scan(&accountID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("check password reset token: %w", err)
	}
	return accountID, nil
}

// HoldPasswordReset is the reset write for a TOTP-enrolled account whose
// caller presented no current TOTP code. In one transaction it claims the
// reset token, stores the new hashes as the account's pending reset (replacing
// an older one: a newer request restarts the clock) bound to the account's
// current posture digest, and deletes the account's reset tokens. The account
// row, its sessions and its TOTP state are not written.
//
// ErrNotFound when the token is dead; ErrConflict, with nothing committed,
// when the token belongs to another account than expectedAccountID or the
// account no longer has TOTP enabled; ErrKeySetGone when newPasswordHash is a
// registration record without its key set.
func (s *Store) HoldPasswordReset(
	ctx context.Context,
	tokenHash string,
	now time.Time,
	expectedAccountID string,
	newPasswordHash string,
	newRecoveryCodeHash string,
	effectiveAt time.Time,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin hold password reset: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	nowFormatted := now.UTC().Format(time.RFC3339Nano)
	var accountID, claimedHash, createdAt, expiresAt string
	if err := tx.QueryRowContext(
		ctx,
		consumeResetTokenSQL,
		nowFormatted,
		tokenHash,
		nowFormatted,
	).Scan(&accountID, &claimedHash, &createdAt, &expiresAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("consume password reset token: %w", err)
	}
	if accountID != expectedAccountID {
		return ErrConflict
	}

	digest, enabled, err := readAccountPosture(ctx, tx, accountID)
	if err != nil {
		return err
	}
	if !enabled {
		return ErrConflict
	}
	if err := requireStoredKeySet(ctx, tx, newPasswordHash); err != nil {
		return err
	}

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO pending_password_resets
		   (account_id, new_password_hash, new_recovery_code_hash, posture_digest, requested_at, effective_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(account_id) DO UPDATE SET
		   new_password_hash = excluded.new_password_hash,
		   new_recovery_code_hash = excluded.new_recovery_code_hash,
		   posture_digest = excluded.posture_digest,
		   requested_at = excluded.requested_at,
		   effective_at = excluded.effective_at`,
		accountID,
		newPasswordHash,
		newRecoveryCodeHash,
		digest,
		nowFormatted,
		effectiveAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return fmt.Errorf("store pending password reset: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM password_reset_tokens WHERE account_id = ?`, accountID); err != nil {
		return fmt.Errorf("delete reset tokens on hold: %w", err)
	}
	// A held reset is the owner's activity: the inactive-account retention
	// sweep must not erase the account while the hold runs.
	if err := touchAccountActivity(ctx, tx, accountID, now); err != nil {
		return err // codecov:ignore -- the update targets the accounts row readAccountPosture just read in the same transaction; failing it after that needs a fake driver, the same deviation as the COMMIT branch below.
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit hold password reset: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return nil
}

// FindPendingPasswordReset returns the account's held reset while it still
// stands: the account's posture digest equals the one stored with it and TOTP
// is still enabled. A row the account has moved past is not returned (the next
// completion attempt deletes it). ErrNotFound when none stands.
func (s *Store) FindPendingPasswordReset(ctx context.Context, accountID string) (PendingPasswordReset, error) {
	var digest, requestedAt, effectiveAt string
	err := s.db.QueryRowContext(
		ctx,
		`SELECT posture_digest, requested_at, effective_at FROM pending_password_resets WHERE account_id = ?`,
		accountID,
	).Scan(&digest, &requestedAt, &effectiveAt)
	if errors.Is(err, sql.ErrNoRows) {
		return PendingPasswordReset{}, ErrNotFound
	}
	if err != nil {
		return PendingPasswordReset{}, fmt.Errorf("find pending password reset: %w", err)
	}
	current, enabled, err := readAccountPosture(ctx, s.db, accountID)
	if err != nil {
		return PendingPasswordReset{}, err
	}
	if !enabled || current != digest {
		return PendingPasswordReset{}, ErrNotFound
	}
	var pending PendingPasswordReset
	if pending.RequestedAt, err = time.Parse(time.RFC3339Nano, requestedAt); err != nil {
		return PendingPasswordReset{}, fmt.Errorf("parse pending reset requested_at: %w", err)
	}
	if pending.EffectiveAt, err = time.Parse(time.RFC3339Nano, effectiveAt); err != nil {
		return PendingPasswordReset{}, fmt.Errorf("parse pending reset effective_at: %w", err)
	}
	return pending, nil
}

// DueHeldCredential returns the stored credential, a hash or a registration
// record, that ApplyDuePendingPasswordReset would give account now, or "" when no
// held reset is due or it stands no more. It writes nothing. An account without
// an id has none, at the price of the same query.
func (s *Store) DueHeldCredential(ctx context.Context, account models.Account, now time.Time) (string, error) {
	var credential, digest string
	err := s.db.QueryRowContext(
		ctx,
		`SELECT new_password_hash, posture_digest FROM pending_password_resets
		 WHERE account_id = ? AND julianday(effective_at) <= julianday(?)`,
		account.ID, now.UTC().Format(time.RFC3339Nano),
	).Scan(&credential, &digest)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil
	case err != nil:
		return "", fmt.Errorf("read due password reset: %w", err)
	case !account.TOTPEnabled,
		digest != postureDigest(account.PasswordHash, account.RecoveryCodeHash, account.TOTPSecretEncrypted, true):
		return "", nil
	}
	return credential, nil
}

// ApplyDuePendingPasswordReset completes the account's held reset once its
// effective time has passed, in one transaction: while the account's posture
// digest still equals the stored one and TOTP is still enabled, it replaces
// the password and recovery-code hashes, clears TOTP (secret, flag, step
// floor), and deletes the account's TOTP challenges, every session and every
// reset token. Otherwise a credential change came first, and the row is
// deleted with nothing applied. Either way the row is gone afterwards; a
// failure in any step rolls everything back.
//
// A held registration record whose key set was replaced meanwhile is applied
// too. Once the server runs with the new keys nobody can sign in with it, but
// the recovery code handed out at the hold comes into force with it and opens
// the next reset. Without that code the account could be lost to its owner.
func (s *Store) ApplyDuePendingPasswordReset(
	ctx context.Context,
	accountID string,
	now time.Time,
) (PendingPasswordResetOutcome, error) {
	nowFormatted := now.UTC().Format(time.RFC3339Nano)
	const dueSQL = `SELECT new_password_hash, new_recovery_code_hash, posture_digest
		 FROM pending_password_resets
		 WHERE account_id = ? AND julianday(effective_at) <= julianday(?)`

	// Read-only pre-check: a sign-in on an account with nothing due opens no
	// write transaction.
	var one int
	if err := s.db.QueryRowContext(
		ctx,
		`SELECT 1 FROM pending_password_resets WHERE account_id = ? AND julianday(effective_at) <= julianday(?)`,
		accountID, nowFormatted,
	).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PendingPasswordResetNone, nil
		}
		return PendingPasswordResetNone, fmt.Errorf("check due pending password reset: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PendingPasswordResetNone, fmt.Errorf("begin apply pending password reset: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var passwordHash, recoveryHash, digest string
	if err := tx.QueryRowContext(ctx, dueSQL, accountID, nowFormatted).Scan(&passwordHash, &recoveryHash, &digest); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// Cancelled or completed by a concurrent caller since the pre-check.
			return PendingPasswordResetNone, nil
		}
		return PendingPasswordResetNone, fmt.Errorf("read pending password reset: %w", err)
	}

	current, enabled, err := readAccountPosture(ctx, tx, accountID)
	if err != nil {
		return PendingPasswordResetNone, err
	}
	outcome := PendingPasswordResetVoided
	if enabled && current == digest {
		outcome = PendingPasswordResetApplied
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE accounts
			 SET password_hash = ?, recovery_code_hash = ?,
			     totp_secret_encrypted = '', totp_enabled = 0, totp_last_used_step = 0
			 WHERE id = ?`,
			passwordHash,
			recoveryHash,
			accountID,
		); err != nil {
			return PendingPasswordResetNone, fmt.Errorf("apply pending password reset: %w", err)
		}
		for _, table := range []string{"totp_challenges", "sessions", "password_reset_tokens"} {
			if _, err := tx.ExecContext(
				ctx,
				`DELETE FROM `+table+` WHERE account_id = ?`, // #nosec G202 -- table ranges only over the fixed literal list above, never user input; account_id is bound as a placeholder
				accountID,
			); err != nil {
				return PendingPasswordResetNone, fmt.Errorf("delete %s on pending reset: %w", table, err)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM pending_password_resets WHERE account_id = ?`, accountID); err != nil {
		return PendingPasswordResetNone, fmt.Errorf("delete pending password reset: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return PendingPasswordResetNone, fmt.Errorf("commit apply pending password reset: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	return outcome, nil
}

// CancelPendingPasswordReset discards the account's held reset for a
// signed-in caller and rotates the recovery code, in one transaction: the
// held reset exists because someone presented the recovery code, so the
// cancel retires that code too. It writes newRecoveryCodeHash, deletes the
// held row, every session of the account (the caller's included), its TOTP
// challenges and its reset tokens; the password and TOTP stay as they are.
//
// ErrSessionRevoked when the caller's session is gone; ErrNotFound when no
// held reset stands (a row the account's credentials moved past is deleted
// then, and nothing is rotated); ErrConflict when it stands but the password
// hash is not verifiedHash any more, and nothing changes then.
func (s *Store) CancelPendingPasswordReset(
	ctx context.Context,
	accountID string,
	sessionTokenHash string,
	verifiedHash string,
	newRecoveryCodeHash string,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin cancel pending password reset: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := requireLiveSession(ctx, tx, s.liveWindow(), accountID, sessionTokenHash); err != nil {
		return err
	}

	var digest string
	if err := tx.QueryRowContext(
		ctx,
		`SELECT posture_digest FROM pending_password_resets WHERE account_id = ?`,
		accountID,
	).Scan(&digest); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("read pending password reset: %w", err)
	}

	current, enabled, err := readAccountPosture(ctx, tx, accountID)
	if err != nil {
		return err
	}
	stands := enabled && current == digest
	if stands {
		result, err := tx.ExecContext(
			ctx,
			`UPDATE accounts SET recovery_code_hash = ? WHERE id = ? AND password_hash = ?`,
			newRecoveryCodeHash,
			accountID,
			verifiedHash,
		)
		if err != nil {
			return fmt.Errorf("rotate recovery code on cancel: %w", err)
		}
		if err := requireOneRow(result, "rotate recovery code on cancel"); err != nil {
			return ErrConflict
		}
		for _, table := range []string{"totp_challenges", "sessions", "password_reset_tokens"} {
			if _, err := tx.ExecContext(
				ctx,
				`DELETE FROM `+table+` WHERE account_id = ?`, // #nosec G202 -- table ranges only over the fixed literal list above, never user input; account_id is bound as a placeholder
				accountID,
			); err != nil {
				return fmt.Errorf("delete %s on cancel: %w", table, err)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM pending_password_resets WHERE account_id = ?`, accountID); err != nil {
		return fmt.Errorf("delete pending password reset: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit cancel pending password reset: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	if !stands {
		// A void hold is cleared but nothing was rotated: the caller must not
		// be handed a recovery code the account does not hold.
		return ErrNotFound
	}
	return nil
}
