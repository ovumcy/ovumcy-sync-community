package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

const (
	pendingResetLogin       = "owner@example.com"
	pendingResetOldPassword = "correct horse battery staple"
	pendingResetNewPassword = "a fresh passphrase for the reset"
)

type enrolledForReset struct {
	auth         *AuthService
	totp         *TOTPService
	now          time.Time
	accountID    string
	sessionToken string
	secret       []byte
	recoveryCode string
}

// enrollForReset registers an account under a fixed clock and enrolls TOTP;
// the clock then moves one step on, so a fresh code is not a replay.
func enrollForReset(t *testing.T) enrolledForReset {
	t.Helper()
	auth, totp, now := fixedTOTPClock(t)
	return enrollForResetOn(t, auth, totp, now)
}

// enrollForResetOn is enrollForReset over services the caller built, so a
// fault-injection test can hand it a file-backed store.
func enrollForResetOn(t *testing.T, auth *AuthService, totp *TOTPService, now time.Time) enrolledForReset {
	t.Helper()
	ctx := context.Background()
	registered, err := auth.Register(ctx, pendingResetLogin, pendingResetOldPassword)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	sessionHash := security.HashToken(registered.SessionToken)
	start, err := totp.StartEnrollment(ctx, registered.AccountID, StepUp{SessionTokenHash: sessionHash, CurrentPassword: pendingResetOldPassword})
	if err != nil {
		t.Fatalf("StartEnrollment: %v", err)
	}
	secret, err := security.DecodeTOTPSecretBase32(start.SecretBase32)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	recovery, err := totp.CompleteEnrollment(ctx, registered.AccountID, sessionHash, security.GenerateTOTPCode(secret, now.Unix()/security.TOTPStepSeconds))
	if err != nil {
		t.Fatalf("CompleteEnrollment: %v", err)
	}
	now = now.Add(security.TOTPStepSeconds * time.Second)
	setTOTPClock(auth, totp, now)
	return enrolledForReset{auth: auth, totp: totp, now: now, accountID: registered.AccountID, sessionToken: registered.SessionToken, secret: secret, recoveryCode: recovery}
}

func (e enrolledForReset) resetToken(t *testing.T) string {
	t.Helper()
	forgot, err := e.auth.ForgotPassword(context.Background(), pendingResetLogin, e.recoveryCode)
	if err != nil {
		t.Fatalf("ForgotPassword: %v", err)
	}
	if !forgot.TOTPRequiredForImmediateReset {
		t.Fatal("forgot-password on a TOTP account must report that an immediate reset needs a code")
	}
	return forgot.ResetToken
}

func (e enrolledForReset) currentCode() string {
	return security.GenerateTOTPCode(e.secret, e.now.Unix()/security.TOTPStepSeconds)
}

func (e enrolledForReset) cancelStepUp(password string) StepUp {
	return StepUp{SessionTokenHash: security.HashToken(e.sessionToken), CurrentPassword: password}
}

// The cancel hands back a fresh recovery code, so a bearer token alone is not
// enough: a wrong password or a missing TOTP code is refused and the hold, the
// session and the recovery code stay as they were.
func TestCancelWithoutStepUpIsRefusedAndKeepsTheHold(t *testing.T) {
	e := enrollForReset(t)
	ctx := context.Background()
	if _, err := e.auth.ResetPassword(ctx, e.resetToken(t), pendingResetNewPassword); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}

	if _, err := e.auth.CancelPendingPasswordReset(ctx, e.accountID, e.cancelStepUp("not the password at all"), e.currentCode()); !errors.Is(err, ErrInvalidCurrentPassword) {
		t.Fatalf("wrong password: got %v, want ErrInvalidCurrentPassword", err)
	}
	if _, err := e.auth.CancelPendingPasswordReset(ctx, e.accountID, e.cancelStepUp(pendingResetOldPassword), ""); err == nil {
		t.Fatal("a cancel without a TOTP code must be refused")
	}
	if _, found, _ := e.auth.GetPendingPasswordReset(ctx, e.accountID); !found {
		t.Fatal("a refused cancel must leave the hold")
	}
	if _, err := e.auth.Authenticate(ctx, e.sessionToken); err != nil {
		t.Fatalf("a refused cancel revokes nothing: %v", err)
	}
}

func (e enrolledForReset) at(when time.Time) {
	setTOTPClock(e.auth, e.totp, when)
}

func TestCodelessResetOfATOTPAccountIsHeldAndChangesNothing(t *testing.T) {
	e := enrollForReset(t)
	ctx := context.Background()

	reset, err := e.auth.ResetPassword(ctx, e.resetToken(t), pendingResetNewPassword)
	if err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if reset.ResetState != PasswordResetStatePending || reset.EffectiveAt == nil {
		t.Fatalf("expected a held reset, got state %q", reset.ResetState)
	}
	if want := e.now.Add(DefaultPasswordResetTOTPDelay); !reset.EffectiveAt.Equal(want) {
		t.Fatalf("effective_at = %s, want %s", reset.EffectiveAt, want)
	}
	if _, err := e.auth.Authenticate(ctx, e.sessionToken); err != nil {
		t.Fatalf("the owner's session must survive a held reset: %v", err)
	}
	if _, err := e.auth.Login(ctx, pendingResetLogin, pendingResetNewPassword); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("the held password must not sign in yet, got %v", err)
	}
	old, err := e.auth.Login(ctx, pendingResetLogin, pendingResetOldPassword)
	if err != nil || old.TOTPChallenge == nil {
		t.Fatalf("the old password must still reach the TOTP challenge, err=%v", err)
	}
	pending, found, err := e.auth.GetPendingPasswordReset(ctx, e.accountID)
	if err != nil || !found || !pending.EffectiveAt.Equal(*reset.EffectiveAt) {
		t.Fatalf("expected the held reset visible to the account, found=%v err=%v", found, err)
	}
	// The held token cannot be replayed.
	if _, err := e.auth.ResetPassword(ctx, "", pendingResetNewPassword); !errors.Is(err, ErrInvalidResetToken) {
		t.Fatalf("expected ErrInvalidResetToken, got %v", err)
	}
}

func TestHeldResetCompletesOnlyAfterTheDelay(t *testing.T) {
	e := enrollForReset(t)
	ctx := context.Background()
	token := e.resetToken(t)
	reset, err := e.auth.ResetPassword(ctx, token, pendingResetNewPassword)
	if err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if _, err := e.auth.ResetPassword(ctx, token, pendingResetNewPassword); !errors.Is(err, ErrInvalidResetToken) {
		t.Fatalf("a held token must be spent, got %v", err)
	}

	e.at(reset.EffectiveAt.Add(-time.Second))
	if _, err := e.auth.Login(ctx, pendingResetLogin, pendingResetNewPassword); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("a second before the delay the held password must not sign in, got %v", err)
	}

	e.at(reset.EffectiveAt.Add(time.Second))
	result, err := e.auth.Login(ctx, pendingResetLogin, pendingResetNewPassword)
	if err != nil {
		t.Fatalf("Login after the delay: %v", err)
	}
	if result.TOTPChallenge != nil || result.SessionToken == "" {
		t.Fatal("expected a password-only session once the held reset completed")
	}
	if _, err := e.auth.Authenticate(ctx, e.sessionToken); err == nil {
		t.Fatal("completion must revoke every session that predates it")
	}
	if _, err := e.auth.ForgotPassword(ctx, pendingResetLogin, e.recoveryCode); !errors.Is(err, ErrInvalidRecoveryCredentials) {
		t.Fatalf("the old recovery code must be retired by completion, got %v", err)
	}
	if _, err := e.auth.ForgotPassword(ctx, pendingResetLogin, reset.RecoveryCode); err != nil {
		t.Fatalf("the recovery code handed out with the held reset must work after it: %v", err)
	}
}

func TestResetWithAValidTOTPCodeIsImmediateAndKeepsTOTP(t *testing.T) {
	e := enrollForReset(t)
	ctx := context.Background()
	reset, err := e.auth.ResetPasswordWithTOTP(ctx, e.resetToken(t), pendingResetNewPassword, e.currentCode())
	if err != nil {
		t.Fatalf("ResetPasswordWithTOTP: %v", err)
	}
	if reset.ResetState != PasswordResetStateCompleted || reset.EffectiveAt != nil {
		t.Fatalf("expected a completed reset, got state %q", reset.ResetState)
	}
	login, err := e.auth.Login(ctx, pendingResetLogin, pendingResetNewPassword)
	if err != nil || login.TOTPChallenge == nil {
		t.Fatalf("the new password must sign in and TOTP must stay enabled, err=%v", err)
	}
	if _, err := e.auth.Authenticate(ctx, e.sessionToken); err == nil {
		t.Fatal("an immediate reset revokes every session")
	}
}

func TestResetWithAWrongTOTPCodeRefusesAndLeavesTheTokenUsable(t *testing.T) {
	e := enrollForReset(t)
	ctx := context.Background()
	token := e.resetToken(t)
	if _, err := e.auth.ResetPasswordWithTOTP(ctx, token, pendingResetNewPassword, wrongTOTPCode(t, e.secret, e.now)); !errors.Is(err, ErrTOTPInvalidCode) {
		t.Fatalf("expected ErrTOTPInvalidCode, got %v", err)
	}
	if _, found, _ := e.auth.GetPendingPasswordReset(ctx, e.accountID); found {
		t.Fatal("a refused code must hold nothing")
	}
	if _, err := e.auth.ResetPasswordWithTOTP(ctx, token, pendingResetNewPassword, e.currentCode()); err != nil {
		t.Fatalf("the token must stay usable after a wrong code: %v", err)
	}
}

func TestResetWithACodeFailsClosedWithoutATOTPVerifier(t *testing.T) {
	e := enrollForReset(t)
	ctx := context.Background()
	token := e.resetToken(t)
	e.auth.AttachTOTPChallengeIssuer(nil)
	if _, err := e.auth.ResetPasswordWithTOTP(ctx, token, pendingResetNewPassword, e.currentCode()); !errors.Is(err, ErrTOTPNotConfigured) {
		t.Fatalf("expected ErrTOTPNotConfigured, got %v", err)
	}
}

func TestResetOfAnAccountWithoutTOTPStaysImmediate(t *testing.T) {
	store := openTestStore(t)
	auth := NewAuthService(store, 24*time.Hour)
	ctx := context.Background()
	registered, err := auth.Register(ctx, pendingResetLogin, pendingResetOldPassword)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	forgot, err := auth.ForgotPassword(ctx, pendingResetLogin, registered.RecoveryCode)
	if err != nil {
		t.Fatalf("ForgotPassword: %v", err)
	}
	if forgot.TOTPRequiredForImmediateReset {
		t.Fatal("an account without TOTP needs no code")
	}
	reset, err := auth.ResetPassword(ctx, forgot.ResetToken, pendingResetNewPassword)
	if err != nil || reset.ResetState != PasswordResetStateCompleted {
		t.Fatalf("expected a completed reset, state %q err=%v", reset.ResetState, err)
	}
	if _, err := auth.Login(ctx, pendingResetLogin, pendingResetNewPassword); err != nil {
		t.Fatalf("the new password must sign in at once: %v", err)
	}
}

func TestCancelRotatesTheRecoveryCodeAndRevokesEverySession(t *testing.T) {
	e := enrollForReset(t)
	ctx := context.Background()
	reset, err := e.auth.ResetPassword(ctx, e.resetToken(t), pendingResetNewPassword)
	if err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}

	fresh, err := e.auth.CancelPendingPasswordReset(ctx, e.accountID, e.cancelStepUp(pendingResetOldPassword), e.currentCode())
	if err != nil {
		t.Fatalf("CancelPendingPasswordReset: %v", err)
	}
	if fresh == "" || fresh == e.recoveryCode || fresh == reset.RecoveryCode {
		t.Fatal("the cancel must hand out a new recovery code")
	}
	if _, err := e.auth.Authenticate(ctx, e.sessionToken); err == nil {
		t.Fatal("the cancel revokes every session, the caller's included")
	}
	if _, err := e.auth.ForgotPassword(ctx, pendingResetLogin, e.recoveryCode); !errors.Is(err, ErrInvalidRecoveryCredentials) {
		t.Fatalf("the code that asked for the reset must stop working, got %v", err)
	}
	if _, found, _ := e.auth.GetPendingPasswordReset(ctx, e.accountID); found {
		t.Fatal("nothing may stay held after a cancel")
	}

	// Past the delay the cancelled reset never applies.
	e.at(reset.EffectiveAt.Add(time.Hour))
	if _, err := e.auth.Login(ctx, pendingResetLogin, pendingResetNewPassword); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("a cancelled reset must never apply, got %v", err)
	}
	login, err := e.auth.Login(ctx, pendingResetLogin, pendingResetOldPassword)
	if err != nil || login.TOTPChallenge == nil {
		t.Fatalf("the password and TOTP stay as they were, err=%v", err)
	}
}

func TestCancelWithNothingHeldRotatesNothing(t *testing.T) {
	e := enrollForReset(t)
	ctx := context.Background()
	if _, err := e.auth.CancelPendingPasswordReset(ctx, e.accountID, e.cancelStepUp(pendingResetOldPassword), e.currentCode()); !errors.Is(err, ErrNoPendingPasswordReset) {
		t.Fatalf("expected ErrNoPendingPasswordReset, got %v", err)
	}
	if _, err := e.auth.Authenticate(ctx, e.sessionToken); err != nil {
		t.Fatalf("a refused cancel revokes nothing: %v", err)
	}
	if _, err := e.auth.ForgotPassword(ctx, pendingResetLogin, e.recoveryCode); err != nil {
		t.Fatalf("a refused cancel rotates nothing: %v", err)
	}
}

func TestACredentialChangeDuringTheWaitVoidsTheHeldReset(t *testing.T) {
	e := enrollForReset(t)
	ctx := context.Background()
	reset, err := e.auth.ResetPassword(ctx, e.resetToken(t), pendingResetNewPassword)
	if err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	// The owner regenerates the recovery code meanwhile.
	if _, err := e.auth.RegenerateRecoveryCode(ctx, e.accountID, StepUp{SessionTokenHash: security.HashToken(e.sessionToken), CurrentPassword: pendingResetOldPassword}, e.currentCode()); err != nil {
		t.Fatalf("RegenerateRecoveryCode: %v", err)
	}
	if _, found, _ := e.auth.GetPendingPasswordReset(ctx, e.accountID); found {
		t.Fatal("a held reset must not stand once the credentials moved")
	}
	e.at(reset.EffectiveAt.Add(time.Hour))
	if _, err := e.auth.Login(ctx, pendingResetLogin, pendingResetNewPassword); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("a voided reset must never apply, got %v", err)
	}
	login, err := e.auth.Login(ctx, pendingResetLogin, pendingResetOldPassword)
	if err != nil || login.TOTPChallenge == nil {
		t.Fatalf("a voided reset leaves the password and TOTP as they were, err=%v", err)
	}
}

func TestPasswordResetTOTPDelayIsConfigurable(t *testing.T) {
	e := enrollForReset(t)
	e.auth.SetPasswordResetTOTPDelay(72 * time.Hour)
	reset, err := e.auth.ResetPassword(context.Background(), e.resetToken(t), pendingResetNewPassword)
	if err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if want := e.now.Add(72 * time.Hour); !reset.EffectiveAt.Equal(want) {
		t.Fatalf("effective_at = %s, want %s", reset.EffectiveAt, want)
	}
}

func TestResetTOTPBudgetIsIndependentOfSignInAndStepUp(t *testing.T) {
	e := enrollForReset(t)
	ctx := fromClient("203.0.113.7")
	token := e.resetToken(t)
	wrong := wrongTOTPCode(t, e.secret, e.now)
	for i := range maxTOTPAttempts {
		if _, err := e.auth.ResetPasswordWithTOTP(ctx, token, pendingResetNewPassword, wrong); !errors.Is(err, ErrTOTPInvalidCode) {
			t.Fatalf("guess %d: expected ErrTOTPInvalidCode, got %v", i+1, err)
		}
	}
	if _, err := e.auth.ResetPasswordWithTOTP(fromClient("198.51.100.9"), token, pendingResetNewPassword, e.currentCode()); !errors.Is(err, ErrTOTPLocked) {
		t.Fatalf("a spent reset budget refuses even a correct code, got %v", err)
	}
	for _, purpose := range []totpPurpose{totpPurposeSignIn, totpPurposeStepUp} {
		if _, err := e.totp.budget(ctx, purpose, e.accountID).reserve(e.now); err != nil {
			t.Fatalf("%s budget was spent by reset guesses: %v", purpose, err)
		}
	}
}
