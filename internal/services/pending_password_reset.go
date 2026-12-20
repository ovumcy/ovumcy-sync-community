package services

import (
	"context"
	"errors"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// DefaultPasswordResetTOTPDelay is how long a recovery-code reset of a
// TOTP-enrolled account that presents no TOTP code is held before it may take
// effect: the owner's window to notice and cancel it from a signed-in device.
// PASSWORD_RESET_TOTP_DELAY overrides it within the configuration's bounds.
const DefaultPasswordResetTOTPDelay = 48 * time.Hour

// ErrNoPendingPasswordReset: the account has no held reset that still stands.
var ErrNoPendingPasswordReset = errors.New("no_pending_password_reset")

// SetPasswordResetTOTPDelay sets the hold of a code-less recovery-code reset
// of a TOTP-enrolled account. A non-positive value keeps
// DefaultPasswordResetTOTPDelay; the configuration layer bounds the rest.
func (s *AuthService) SetPasswordResetTOTPDelay(delay time.Duration) {
	s.resetTOTPDelay = delay
}

func (s *AuthService) passwordResetTOTPDelay() time.Duration {
	if s.resetTOTPDelay <= 0 {
		return DefaultPasswordResetTOTPDelay
	}
	return s.resetTOTPDelay
}

// GetPendingPasswordReset reports the account's held reset, if one stands.
func (s *AuthService) GetPendingPasswordReset(ctx context.Context, accountID string) (db.PendingPasswordReset, bool, error) {
	pending, err := s.store.FindPendingPasswordReset(ctx, accountID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return db.PendingPasswordReset{}, false, nil
		}
		return db.PendingPasswordReset{}, false, err
	}
	return pending, true, nil
}

// CancelPendingPasswordReset discards the account's held reset for a
// signed-in caller; it asks for no re-authentication, since cancelling is
// protective. The held reset exists because someone presented the recovery
// code, so the cancel also rotates it, in the same transaction, and revokes
// every session of the account, the caller's included: the code that asked
// for the reset stops working, and the new code is returned once. The
// password and TOTP stay as they are. ErrNoPendingPasswordReset when nothing
// stands (nothing is rotated then); ErrUnauthorized when the caller's session
// is gone.
func (s *AuthService) CancelPendingPasswordReset(ctx context.Context, accountID string, sessionTokenHash string) (string, error) {
	plainRecovery, recoveryHash, err := security.NewRecoveryCode()
	if err != nil {
		return "", err // codecov:ignore -- crypto-primitive error that cannot occur in practice (see internal/security/password.go's own codecov:ignore annotation on NewRecoveryCode's internal rand.Read).
	}
	err = s.store.CancelPendingPasswordReset(ctx, accountID, sessionTokenHash, recoveryHash)
	switch {
	case err == nil:
		return plainRecovery, nil
	case errors.Is(err, db.ErrNotFound):
		return "", ErrNoPendingPasswordReset
	case errors.Is(err, db.ErrSessionRevoked):
		return "", ErrUnauthorized
	}
	return "", err
}

// completeDuePendingReset applies the account's held reset when its delay has
// passed (db.Store.ApplyDuePendingPasswordReset: one conditional transaction
// that voids it instead when the credentials moved) and returns the account
// as it stands afterwards. Sign-in and forgot-password run it first, so the
// held credentials take effect at the first attempt that would use them.
func (s *AuthService) completeDuePendingReset(ctx context.Context, account models.Account) (models.Account, error) {
	outcome, err := s.store.ApplyDuePendingPasswordReset(ctx, account.ID, s.now().UTC())
	if err != nil {
		return models.Account{}, err
	}
	if outcome != db.PendingPasswordResetApplied {
		return account, nil
	}
	return s.store.FindAccountByID(ctx, account.ID)
}
