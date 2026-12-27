package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
)

func TestAuthServiceRegisterAndLogin(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)

	result, err := service.Register(
		context.Background(),
		"Owner@Example.com",
		"correct horse battery staple",
	)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if result.AccountID == "" || result.SessionToken == "" {
		t.Fatalf("register result missing fields: %#v", result)
	}
	account, err := store.FindAccountByID(context.Background(), result.AccountID)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}
	if account.Mode != "self_hosted" {
		t.Fatalf("expected self_hosted account mode, got %#v", account)
	}
	if account.PremiumActive {
		t.Fatalf("expected self-hosted account to stay free, got %#v", account)
	}

	loginResult, err := service.Login(
		context.Background(),
		"owner@example.com",
		"correct horse battery staple",
	)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if loginResult.SessionToken == "" {
		t.Fatal("expected login session token")
	}
}

func TestAuthServiceCreatesManagedSessionForExistingAccount(t *testing.T) {
	store := openTestStore(t)
	authService := NewAuthService(store, 24*time.Hour)
	bridgeService := NewManagedBridgeService(store, authService)

	result, err := bridgeService.CreateManagedSession(context.Background(), "managedacct1234")
	if err != nil {
		t.Fatalf("CreateManagedSession returned error: %v", err)
	}
	if result.SessionToken == "" {
		t.Fatal("expected managed session token")
	}

	account, err := store.FindAccountByID(context.Background(), "managedacct1234")
	if err != nil {
		t.Fatalf("FindAccountByID returned error: %v", err)
	}
	if account.Mode != "managed" || !account.PremiumActive {
		t.Fatalf("unexpected managed account flags: %#v", account)
	}
}

func TestAuthServiceDuplicateRegistrationIsGeneric(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)

	if _, err := service.Register(
		context.Background(),
		"owner@example.com",
		"correct horse battery staple",
	); err != nil {
		t.Fatalf("seed register: %v", err)
	}

	_, err := service.Register(
		context.Background(),
		"owner@example.com",
		"correct horse battery staple",
	)
	if err != ErrRegistrationFailed {
		t.Fatalf("expected ErrRegistrationFailed, got %v", err)
	}
}

func TestAuthServiceInvalidCredentialsStayGeneric(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)

	if _, err := service.Register(
		context.Background(),
		"owner@example.com",
		"correct horse battery staple",
	); err != nil {
		t.Fatalf("seed register: %v", err)
	}

	_, err := service.Login(context.Background(), "owner@example.com", "wrong password")
	if err != ErrInvalidCredentials {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
}

func TestAuthServiceRevokesSession(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)

	result, err := service.Register(
		context.Background(),
		"owner@example.com",
		"correct horse battery staple",
	)
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	if _, err := service.RevokeSession(context.Background(), result.SessionToken); err != nil {
		t.Fatalf("revoke session: %v", err)
	}

	if _, err := service.Authenticate(context.Background(), result.SessionToken); err != ErrUnauthorized {
		t.Fatalf("expected ErrUnauthorized after revoke, got %v", err)
	}
}

func TestAuthServiceRejectsEmptyAndExpiredSession(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, time.Hour)

	if _, err := service.Authenticate(context.Background(), ""); err != ErrUnauthorized {
		t.Fatalf("expected ErrUnauthorized for empty token, got %v", err)
	}

	result, err := service.Register(
		context.Background(),
		"owner@example.com",
		"correct horse battery staple",
	)
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	service.now = func() time.Time {
		return result.SessionExpiresAt.Add(time.Second)
	}
	if _, err := service.Authenticate(context.Background(), result.SessionToken); err != ErrUnauthorized {
		t.Fatalf("expected ErrUnauthorized for expired session, got %v", err)
	}
}

func TestAuthServiceManagedMintRefusesLapsedMissingAndSelfHostedAccounts(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	bridge := NewManagedBridgeService(store, service)
	ctx := context.Background()
	const accountID = "managedacct1234"

	if _, err := bridge.CreateManagedSession(ctx, accountID); err != nil {
		t.Fatalf("create managed session: %v", err)
	}
	// The lapse lands between the mint's upsert and its session insert.
	if err := bridge.SetAccountLapseSignal(ctx, accountID, false, time.Now().UTC()); err != nil {
		t.Fatalf("lapse account: %v", err)
	}
	if _, err := service.CreateSessionForUnlapsedManagedAccount(ctx, accountID); !errors.Is(err, ErrManagedAccountLapsed) {
		t.Fatalf("expected ErrManagedAccountLapsed for a lapsed account, got %v", err)
	}

	if _, err := service.CreateSessionForUnlapsedManagedAccount(ctx, "missingacct1234"); !errors.Is(err, ErrManagedAccountLapsed) {
		t.Fatalf("expected ErrManagedAccountLapsed for a missing account, got %v", err)
	}

	registered, err := service.Register(ctx, "selfhosted@example.com", "correct horse battery staple")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := service.CreateSessionForUnlapsedManagedAccount(ctx, registered.AccountID); !errors.Is(err, ErrManagedAccountLapsed) {
		t.Fatalf("expected a refusal for a self-hosted account, got %v", err)
	}
}

func TestAuthServiceLoginFailsClosedWhenTOTPEnabledButNoIssuer(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)

	// Enroll an account, then mark it TOTP-enabled while leaving the challenge
	// issuer unattached. This is the shape of a server that had
	// FIELD_ENCRYPTION_KEY set when the owner enrolled but is now running
	// without it: account.TOTPEnabled is true, s.totpChallenges is nil.
	result, err := service.Register(
		context.Background(),
		"owner@example.com",
		"correct horse battery staple",
	)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := store.UpdateTOTPSecretAndEnabled(
		context.Background(),
		result.AccountID,
		"ciphertext-placeholder",
		true,
	); err != nil {
		t.Fatalf("enable totp: %v", err)
	}

	loginResult, err := service.Login(
		context.Background(),
		"owner@example.com",
		"correct horse battery staple",
	)
	if err != ErrTOTPNotConfigured {
		t.Fatalf("expected ErrTOTPNotConfigured (fail closed), got %v", err)
	}
	if loginResult.SessionToken != "" {
		t.Fatalf("expected no session token on fail-closed login, got %#v", loginResult)
	}
}

func openTestStore(t *testing.T) *db.Store {
	t.Helper()

	store, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})

	if err := store.ApplyMigrations(context.Background()); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	return store
}
