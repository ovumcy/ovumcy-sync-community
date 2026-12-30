package services

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/registry/registrytest"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// opaqueRecordInColumn is what stands in accounts.password_hash for an account
// that signs in with OPAQUE: a point of the curve, x = 5, and 96 bytes that a
// record may hold as it likes.
var opaqueRecordInColumn = "opaque1$00112233445566aa$1$" + base64.StdEncoding.EncodeToString(append([]byte{2, 32: 5}, make([]byte, 96)...))

func storeOpaqueRecord(t *testing.T, auth *AuthService, accountID string) {
	t.Helper()
	if err := auth.store.UpdateAccountPasswordHash(context.Background(), accountID, opaqueRecordInColumn); err != nil {
		t.Fatalf("store the record: %v", err)
	}
}

func holdsOpaqueRecord(t *testing.T, auth *AuthService, accountID string) {
	t.Helper()
	account, err := auth.store.FindAccountByID(context.Background(), accountID)
	if err != nil || account.PasswordHash != opaqueRecordInColumn {
		t.Fatalf("the stored record changed: %q, %v", account.PasswordHash, err)
	}
}

// Every password a caller could try, the one the account had before included.
func passwordsAgainstARecord(former string) []string {
	return []string{former, opaqueRecordInColumn, "opaque1$", strings.Repeat("a", security.MaxPasswordBytes)}
}

// A password sign-in on an account with a record is refused as for an unknown
// login, after the same work, and rewrites nothing.
func TestLoginRefusesAnOpaqueRecordLikeAnUnknownLogin(t *testing.T) {
	store := openTestStore(t)
	auth := NewAuthService(store, 24*time.Hour)
	registered, err := auth.Register(context.Background(), "owner@example.com", stepUpTestPassword)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	storeOpaqueRecord(t, auth, registered.AccountID)
	count := withCountingPasswordEqualizer(t)
	for i, password := range passwordsAgainstARecord(stepUpTestPassword) {
		result, err := auth.Login(context.Background(), "owner@example.com", password)
		if !errors.Is(err, ErrInvalidCredentials) || result.SessionToken != "" || result.TOTPChallenge != nil {
			t.Fatalf("password %d: got %v and session %v", i, err, result.SessionToken != "")
		}
		if *count != i+1 {
			t.Fatalf("password %d: %d timing equalizations in all, want %d", i, *count, i+1)
		}
	}
	holdsOpaqueRecord(t, auth, registered.AccountID)
}

// No request that asks for the password again passes on an account with a
// record, with the right code of the second factor beside it.
func TestEveryStepUpRefusesAnOpaqueRecord(t *testing.T) {
	f := newStepUpCodeFixture(t)
	ctx := context.Background()
	f.attachDevice(t, "device-aaaa1111")
	storeOpaqueRecord(t, f.auth, f.accountID)
	device := registrytest.NewDevice()
	startOver := genesisInput(registrytest.NewLedger(registrytest.NewPhrase(), device), device)
	startOver.Operation = StateStartOver

	for name, action := range map[string]func(StepUp) error{
		"change password": func(s StepUp) error {
			_, err := f.auth.ChangePassword(ctx, f.accountID, s.SessionTokenHash, s.CurrentPassword, "a fresh passphrase to set", s.TOTPCode)
			return err
		},
		"new recovery code": func(s StepUp) error {
			_, err := f.auth.RegenerateRecoveryCode(ctx, f.accountID, s, s.TOTPCode)
			return err
		},
		"delete account": func(s StepUp) error { return f.auth.DeleteAccount(ctx, f.accountID, s) },
		"disable totp":   func(s StepUp) error { return f.totp.Disable(ctx, f.accountID, s) },
		"remove device": func(s StepUp) error {
			return f.sync.RemoveDevice(ctx, f.accountID, s, "device-aaaa1111")
		},
		"recovery key": func(s StepUp) error {
			_, err := f.sync.PutRecoveryKeyPackage(ctx, f.accountID, s, validRecoveryKeyPackageInput())
			return err
		},
		"rekey": func(s StepUp) error {
			_, _, err := f.sync.Rekey(ctx, f.accountID, s, RekeyInput{
				RecoveryKey: validRecoveryKeyPackageInput(), Blob: rekeyBlobInput("sealed", 1), ExpectedGeneration: expectGeneration(0),
			})
			return err
		},
		"start over": func(s StepUp) error {
			account, err := f.auth.store.FindAccountByID(ctx, f.accountID)
			if err != nil {
				return err
			}
			_, _, err = f.sync.WriteState(ctx, account, s, startOver)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			for i, password := range passwordsAgainstARecord(totpWindowTestPassword) {
				stepUp := f.stepUp(f.code())
				stepUp.CurrentPassword = password
				if err := action(stepUp); !errors.Is(err, ErrPasswordProofRequired) {
					t.Fatalf("password %d: got %v, want ErrPasswordProofRequired", i, err)
				}
			}
			if err := action(StepUp{SessionTokenHash: f.sessionHash, TOTPCode: f.code()}); !errors.Is(err, ErrCurrentPasswordMissing) {
				t.Fatalf("no password: got %v, want ErrCurrentPasswordMissing", err)
			}
			holdsOpaqueRecord(t, f.auth, f.accountID)
		})
	}
	if devices, err := f.sync.ListDevices(ctx, f.accountID); err != nil || len(devices) != 1 {
		t.Fatalf("%d devices left, %v", len(devices), err)
	}
}

func TestEnrollmentAndCancelRefuseAnOpaqueRecord(t *testing.T) {
	ctx := context.Background()

	auth, totp, _ := fixedTOTPClock(t)
	registered, err := auth.Register(ctx, "owner@example.com", stepUpTestPassword)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	storeOpaqueRecord(t, auth, registered.AccountID)
	if _, err := totp.StartEnrollment(ctx, registered.AccountID, ownerStepUp(registered)); !errors.Is(err, ErrPasswordProofRequired) {
		t.Fatalf("enrollment: got %v, want ErrPasswordProofRequired", err)
	}

	// The record is stored before the reset is asked for, so the hold stands on
	// it: the digest over the credentials covers a record as it does a hash.
	e := enrollForReset(t)
	storeOpaqueRecord(t, e.auth, e.accountID)
	if _, err := e.auth.ResetPassword(ctx, e.resetToken(t), pendingResetNewPassword); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if _, err := e.auth.CancelPendingPasswordReset(ctx, e.accountID, e.cancelStepUp(pendingResetOldPassword), e.currentCode()); !errors.Is(err, ErrPasswordProofRequired) {
		t.Fatalf("cancel: got %v, want ErrPasswordProofRequired", err)
	}
	if _, found, err := e.auth.GetPendingPasswordReset(ctx, e.accountID); err != nil || !found {
		t.Fatalf("the hold on a record did not stand: %v, %v", found, err)
	}
	holdsOpaqueRecord(t, e.auth, e.accountID)

	// Another credential in the meantime voids the hold.
	if err := e.auth.store.UpdateAccountPasswordHash(ctx, e.accountID, opaqueRecordInColumn+"x"); err != nil {
		t.Fatal(err)
	}
	if _, found, err := e.auth.GetPendingPasswordReset(ctx, e.accountID); err != nil || found {
		t.Fatalf("a changed record left the hold standing: %v, %v", found, err)
	}
}

// The way out for such an account is the recovery code, as for a lost password.
func TestTheRecoveryCodeResetsAnAccountWithAnOpaqueRecord(t *testing.T) {
	store := openTestStore(t)
	auth := NewAuthService(store, 24*time.Hour)
	ctx := context.Background()
	registered, err := auth.Register(ctx, "owner@example.com", stepUpTestPassword)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	storeOpaqueRecord(t, auth, registered.AccountID)
	forgot, err := auth.ForgotPassword(ctx, "owner@example.com", registered.RecoveryCode)
	if err != nil {
		t.Fatalf("ForgotPassword: %v", err)
	}
	if _, err := auth.ResetPassword(ctx, forgot.ResetToken, "a fresh passphrase to set"); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if _, err := auth.Login(ctx, "owner@example.com", "a fresh passphrase to set"); err != nil {
		t.Fatalf("sign-in after the reset: %v", err)
	}
}
