package services

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// execRawSQL runs one statement through a second connection to the database
// file, the same fault-injection route as dropTable.
func execRawSQL(t *testing.T, dbPath string, statement string) {
	t.Helper()

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() {
		_ = raw.Close()
	}()
	if _, err := raw.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
		t.Fatalf("configure raw sqlite: %v", err)
	}
	if _, err := raw.Exec(statement); err != nil {
		t.Fatalf("raw statement %q: %v", statement, err)
	}
}

func requireErrorContaining(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("expected an error naming %q, got %v", want, err)
	}
}

// enrollHeldOnFile enrolls TOTP on a file-backed store and holds a codeless
// reset, so a test can break exactly one table or column afterwards.
func enrollHeldOnFile(t *testing.T) (enrolledForReset, string) {
	t.Helper()
	auth, totp, dbPath, now := newFileBackedTOTPServices(t)
	e := enrollForResetOn(t, auth, totp, now)
	if _, err := e.auth.ResetPassword(context.Background(), e.resetToken(t), pendingResetNewPassword); err != nil {
		t.Fatalf("hold the reset: %v", err)
	}
	return e, dbPath
}

func TestGetPendingPasswordResetSurfacesAStoreFailure(t *testing.T) {
	e, dbPath := enrollHeldOnFile(t)
	dropTable(t, dbPath, "pending_password_resets")

	_, found, err := e.auth.GetPendingPasswordReset(context.Background(), e.accountID)
	requireErrorContaining(t, err, "find pending password reset")
	if found {
		t.Fatal("a failed read must not report a hold")
	}
}

func TestCancelPendingPasswordResetSurfacesFailuresAndKeepsTheRecoveryCode(t *testing.T) {
	ctx := context.Background()

	t.Run("a failing hold read", func(t *testing.T) {
		e, dbPath := enrollHeldOnFile(t)
		dropTable(t, dbPath, "pending_password_resets")
		_, err := e.auth.CancelPendingPasswordReset(ctx, e.accountID, e.cancelStepUp(pendingResetOldPassword), e.currentCode())
		requireErrorContaining(t, err, "find pending password reset")
	})

	t.Run("a failing account read", func(t *testing.T) {
		e, dbPath := enrollHeldOnFile(t)
		// The hold's own posture read does not name created_at; the account
		// lookup does.
		dropColumn(t, dbPath, "accounts", "created_at")
		_, err := e.auth.CancelPendingPasswordReset(ctx, e.accountID, e.cancelStepUp(pendingResetOldPassword), e.currentCode())
		if err == nil || errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expected the store failure itself, got %v", err)
		}
	})

	t.Run("TOTP enrolled but no verifier fails closed", func(t *testing.T) {
		e := enrollForReset(t)
		if _, err := e.auth.ResetPassword(ctx, e.resetToken(t), pendingResetNewPassword); err != nil {
			t.Fatalf("hold the reset: %v", err)
		}
		e.auth.totpChallenges = nil
		_, err := e.auth.CancelPendingPasswordReset(ctx, e.accountID, e.cancelStepUp(pendingResetOldPassword), e.currentCode())
		if !errors.Is(err, ErrTOTPNotConfigured) {
			t.Fatalf("got %v, want ErrTOTPNotConfigured", err)
		}
		if _, found, _ := e.auth.GetPendingPasswordReset(ctx, e.accountID); !found {
			t.Fatal("a refused cancel must leave the hold")
		}
	})

	t.Run("a hold that the credentials moved past mid-cancel rotates nothing", func(t *testing.T) {
		e, dbPath := enrollHeldOnFile(t)
		before, err := e.auth.store.FindAccountByID(ctx, e.accountID)
		if err != nil {
			t.Fatalf("find: %v", err)
		}
		// The step claim of the code check writes the account row; a concurrent
		// credential change landing then is simulated by voiding the hold there.
		execRawSQL(t, dbPath, `CREATE TRIGGER void_hold AFTER UPDATE ON accounts BEGIN UPDATE pending_password_resets SET posture_digest = 'moved' WHERE account_id = NEW.id; END`)
		_, err = e.auth.CancelPendingPasswordReset(ctx, e.accountID, e.cancelStepUp(pendingResetOldPassword), e.currentCode())
		if !errors.Is(err, ErrNoPendingPasswordReset) {
			t.Fatalf("got %v, want ErrNoPendingPasswordReset", err)
		}
		after, err := e.auth.store.FindAccountByID(ctx, e.accountID)
		if err != nil {
			t.Fatalf("find after: %v", err)
		}
		if after.RecoveryCodeHash != before.RecoveryCodeHash {
			t.Fatal("a void hold's cancel must not rotate the recovery code")
		}
	})

	t.Run("a session that is gone is unauthorized", func(t *testing.T) {
		e, _ := enrollHeldOnFile(t)
		stepUp := e.cancelStepUp(pendingResetOldPassword)
		stepUp.SessionTokenHash = "a-session-that-was-never-issued"
		_, err := e.auth.CancelPendingPasswordReset(ctx, e.accountID, stepUp, e.currentCode())
		if !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("got %v, want ErrUnauthorized", err)
		}
		if _, found, _ := e.auth.GetPendingPasswordReset(ctx, e.accountID); !found {
			t.Fatal("a refused cancel must leave the hold")
		}
	})

	t.Run("a failing store write surfaces and keeps the hold", func(t *testing.T) {
		e, dbPath := enrollHeldOnFile(t)
		dropTable(t, dbPath, "totp_challenges")
		_, err := e.auth.CancelPendingPasswordReset(ctx, e.accountID, e.cancelStepUp(pendingResetOldPassword), e.currentCode())
		requireErrorContaining(t, err, "on cancel")
		if _, found, _ := e.auth.GetPendingPasswordReset(ctx, e.accountID); !found {
			t.Fatal("a failed cancel must leave the hold")
		}
	})
}

// A failure of the due-hold completion stops the attempt on both paths that
// run it first, instead of judging the credentials against a stale account.
func TestCompletingADueHoldSurfacesAStoreFailure(t *testing.T) {
	ctx := context.Background()

	t.Run("sign-in", func(t *testing.T) {
		e, dbPath := enrollHeldOnFile(t)
		dropTable(t, dbPath, "pending_password_resets")
		_, err := e.auth.Login(ctx, pendingResetLogin, pendingResetOldPassword)
		requireErrorContaining(t, err, "check due pending password reset")
	})

	t.Run("forgot-password", func(t *testing.T) {
		e, dbPath := enrollHeldOnFile(t)
		dropTable(t, dbPath, "pending_password_resets")
		_, err := e.auth.ForgotPassword(ctx, pendingResetLogin, e.recoveryCode)
		requireErrorContaining(t, err, "check due pending password reset")
	})
}

func TestCodelessResetSurfacesAFailureToHold(t *testing.T) {
	ctx := context.Background()

	t.Run("a store failure is not reported as a dead token", func(t *testing.T) {
		auth, totp, dbPath, now := newFileBackedTOTPServices(t)
		e := enrollForResetOn(t, auth, totp, now)
		token := e.resetToken(t)
		dropTable(t, dbPath, "pending_password_resets")

		_, err := e.auth.ResetPassword(ctx, token, pendingResetNewPassword)
		requireErrorContaining(t, err, "store pending password reset")
		if errors.Is(err, ErrInvalidResetToken) {
			t.Fatal("a store failure must not read as a dead token")
		}
	})

	t.Run("a token that dies between the precheck and the claim is invalid", func(t *testing.T) {
		e := enrollForReset(t)
		token := e.resetToken(t)
		// The precheck reads the clock once with the token live; the claim reads
		// it again after the token's expiry.
		calls := 0
		start := e.now
		e.auth.now = func() time.Time {
			calls++
			if calls == 1 {
				return start
			}
			return start.Add(24 * time.Hour)
		}

		_, err := e.auth.ResetPassword(ctx, token, pendingResetNewPassword)
		if !errors.Is(err, ErrInvalidResetToken) {
			t.Fatalf("got %v, want ErrInvalidResetToken", err)
		}
		if calls < 2 {
			t.Fatalf("the clock was read %d times; the claim never ran", calls)
		}
	})
}

func TestVerifyAccountCodeForResetFailsClosedWithoutAKey(t *testing.T) {
	store := openTestStore(t)
	auth := NewAuthService(store, 24*time.Hour)
	unconfigured := NewTOTPService(store, auth, nil, "ovumcy-sync-community-test")

	err := unconfigured.VerifyAccountCodeForReset(context.Background(), models.Account{ID: "any-account"}, "123456")
	if !errors.Is(err, ErrTOTPNotConfigured) {
		t.Fatalf("got %v, want ErrTOTPNotConfigured", err)
	}
}
