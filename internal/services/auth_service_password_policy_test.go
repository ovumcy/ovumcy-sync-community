package services

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// commonTestPassword is on the embedded common-password list.
const commonTestPassword = "winniethepooh"

func TestRegisterRefusesCommonAndContextPasswords(t *testing.T) {
	service := NewAuthService(openTestStore(t), 24*time.Hour)
	ctx := context.Background()

	for _, password := range []string{commonTestPassword, "my ovumcy secret", "Dana.Quill@example.com!"} {
		if _, err := service.Register(ctx, "dana.quill@example.com", password); !errors.Is(err, ErrInvalidRegistrationInput) {
			t.Fatalf("%q: want ErrInvalidRegistrationInput, got %v", password, err)
		}
	}
	if _, err := service.Register(ctx, "dana.quill@example.com", lengthTestPassword); err != nil {
		t.Fatalf("a sound password must register: %v", err)
	}
}

func TestChangePasswordRefusesCommonAndContextPasswords(t *testing.T) {
	service := NewAuthService(openTestStore(t), 24*time.Hour)
	ctx := context.Background()

	registered, err := service.Register(ctx, "dana.quill@example.com", lengthTestPassword)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	for _, password := range []string{commonTestPassword, "my ovumcy secret", "Dana.Quill@example.com!"} {
		_, err := service.ChangePassword(ctx, registered.AccountID, security.HashToken(registered.SessionToken), lengthTestPassword, password, "")
		if !errors.Is(err, ErrWeakNewPassword) {
			t.Fatalf("%q: want ErrWeakNewPassword, got %v", password, err)
		}
	}
	if _, err := service.Login(ctx, "dana.quill@example.com", lengthTestPassword); err != nil {
		t.Fatalf("the old password must still log in: %v", err)
	}
}

func TestResetPasswordRefusesCommonPasswordsAndKeepsTheToken(t *testing.T) {
	service := NewAuthService(openTestStore(t), 24*time.Hour)
	ctx := context.Background()

	registered, err := service.Register(ctx, "dana.quill@example.com", lengthTestPassword)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	forgot, err := service.ForgotPassword(ctx, "dana.quill@example.com", registered.RecoveryCode)
	if err != nil {
		t.Fatalf("forgot password: %v", err)
	}
	for _, password := range []string{commonTestPassword, "my ovumcy secret"} {
		if _, err := service.ResetPassword(ctx, forgot.ResetToken, password); !errors.Is(err, ErrWeakNewPassword) {
			t.Fatalf("%q: want ErrWeakNewPassword, got %v", password, err)
		}
	}
	if _, err := service.ResetPassword(ctx, forgot.ResetToken, "a brand new password"); err != nil {
		t.Fatalf("the token must survive the refused attempts: %v", err)
	}
}

// Login never screens: an account whose stored password predates the list
// keeps logging in.
func TestLoginIgnoresThePasswordPolicy(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	ctx := context.Background()

	registered, err := service.Register(ctx, "dana.quill@example.com", lengthTestPassword)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	legacyHash, err := security.HashPasswordForRehash(commonTestPassword)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if err := store.UpdateAccountPasswordHash(ctx, registered.AccountID, legacyHash); err != nil {
		t.Fatalf("seed legacy hash: %v", err)
	}
	if _, err := service.Login(ctx, "dana.quill@example.com", commonTestPassword); err != nil {
		t.Fatalf("a legacy common password must still log in: %v", err)
	}
}

// A long passphrase registers, logs in, and its 72-byte prefix does not.
func TestLongPassphraseLoginAndPrefixRefusal(t *testing.T) {
	service := NewAuthService(openTestStore(t), 24*time.Hour)
	ctx := context.Background()

	passphrase := strings.Repeat("ж", 64)
	if _, err := service.Register(ctx, "dana.quill@example.com", passphrase); err != nil {
		t.Fatalf("a 64-character Cyrillic passphrase must register: %v", err)
	}
	if _, err := service.Login(ctx, "dana.quill@example.com", passphrase); err != nil {
		t.Fatalf("login with the passphrase: %v", err)
	}
	if _, err := service.Login(ctx, "dana.quill@example.com", passphrase[:72]); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("the 72-byte prefix must not log in, got %v", err)
	}
}

// A 72-byte password's account does not accept a longer input that shares its
// prefix.
func TestLoginRefusesA73ByteInputAgainstA72BytePassword(t *testing.T) {
	service := NewAuthService(openTestStore(t), 24*time.Hour)
	ctx := context.Background()

	password := strings.Repeat("q", 72)
	if _, err := service.Register(ctx, "dana.quill@example.com", password); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := service.Login(ctx, "dana.quill@example.com", password+"q"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("a 73-byte input must not log in, got %v", err)
	}
	if _, err := service.Login(ctx, "dana.quill@example.com", password); err != nil {
		t.Fatalf("the exact password must log in: %v", err)
	}
}
