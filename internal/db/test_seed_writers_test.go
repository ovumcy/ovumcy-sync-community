package db

import (
	"context"
	"fmt"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// These two writers have no production caller: every production write goes
// through a session-guarded variant (UpsertRecoveryKeyPackageForSession,
// InsertRecoveryKeyPackageForSession) or the in-memory limiter. They stay
// here, in test builds only, as seed helpers, so an exported unguarded writer
// never ships in the binary.

// UpsertRecoveryKeyPackage seeds or overwrites a recovery-key package with no
// session or step-up check.
func (s *Store) UpsertRecoveryKeyPackage(
	ctx context.Context,
	recoveryKeyPackage models.RecoveryKeyPackage,
) (models.RecoveryKeyPackage, error) {
	return upsertRecoveryKeyPackage(ctx, s.db, recoveryKeyPackage)
}

// mintManagedSession is CreateSessionForUnlapsedManagedAccount for tests that
// do not read the stored state.
func (s *Store) mintManagedSession(ctx context.Context, session models.Session, maxSessions int, authorizedAt *time.Time) error {
	_, err := s.CreateSessionForUnlapsedManagedAccount(ctx, ManagedMint{Session: session, MaxSessions: maxSessions, AuthorizedAt: authorizedAt})
	return err
}

// ReserveTOTPAttempt takes one slot of the account's failed-TOTP budget in a
// single upsert: a window that started at or before now-window (or in the
// future, after a clock step back) restarts at now with the count at 1;
// otherwise the count rises until it reaches maxAttempts+1 and stays there.
func (s *Store) ReserveTOTPAttempt(
	ctx context.Context,
	accountID string,
	now time.Time,
	window time.Duration,
	maxAttempts int,
) (reserved bool, windowEndsAt time.Time, err error) {
	nowUnix := now.UTC().Unix()
	cutoff := nowUnix - int64(window/time.Second)

	var startedUnix int64
	var attempts int
	if err := s.db.QueryRowContext(
		ctx,
		`INSERT INTO totp_failure_windows (account_id, window_started_unix, failed_attempts)
VALUES (?1, ?2, 1)
ON CONFLICT(account_id) DO UPDATE SET
  window_started_unix = CASE WHEN window_started_unix <= ?3 OR window_started_unix > ?2 THEN ?2 ELSE window_started_unix END,
  failed_attempts = CASE
    WHEN window_started_unix <= ?3 OR window_started_unix > ?2 THEN 1
    WHEN failed_attempts <= ?4 THEN failed_attempts + 1
    ELSE failed_attempts
  END
RETURNING window_started_unix, failed_attempts`,
		accountID,
		nowUnix,
		cutoff,
		maxAttempts,
	).Scan(&startedUnix, &attempts); err != nil {
		return false, time.Time{}, fmt.Errorf("reserve totp attempt: %w", err)
	}
	if attempts <= maxAttempts {
		return true, time.Time{}, nil
	}
	return false, time.Unix(startedUnix, 0).UTC().Add(window), nil
}
