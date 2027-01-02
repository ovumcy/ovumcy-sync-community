package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// afterCode runs land once a step-up code has verified, between a request's
// read of the account and its write.
type afterCode struct {
	TOTPChallengeIssuer
	land func()
}

func (a afterCode) VerifyAccountCode(ctx context.Context, account models.Account, code string) error {
	if err := a.TOTPChallengeIssuer.VerifyAccountCode(ctx, account, code); err != nil {
		return err
	}
	a.land()
	return nil
}

// A regeneration that loses to a write which keeps the caller's session says
// so. One that loses to another regeneration has no session any more and
// answers unauthorized.
func TestRegenerateRecoveryCodeNamesALostRace(t *testing.T) {
	for _, testCase := range []struct {
		name string
		land func(ctx context.Context, store *db.Store, account models.Account, session, winner string) error
		want error
	}{
		{"password change by the same session", func(ctx context.Context, store *db.Store, account models.Account, session, winner string) error {
			return store.ChangeAccountPassword(ctx, account.ID, account.PasswordHash, account.RecoveryCodeHash, account.PasswordHash, winner, session)
		}, ErrRecoveryCodeChanged},
		{"another regeneration", func(ctx context.Context, store *db.Store, account models.Account, session, winner string) error {
			return store.UpdateAccountRecoveryCodeHash(ctx, account.ID, session, account.RecoveryCodeHash, account.PasswordHash, winner)
		}, ErrUnauthorized},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			auth, totp, now := fixedTOTPClock(t)
			ctx := context.Background()
			accountID, token, secret, _ := enrollTOTP(t, auth, totp, now)
			later := now.Add(security.TOTPStepSeconds * time.Second)
			setTOTPClock(auth, totp, later)
			session := security.HashToken(token)
			const winner = "the-other-regeneration"
			auth.totpChallenges = afterCode{totp, func() {
				account, err := auth.store.FindAccountByID(ctx, accountID)
				if err != nil {
					t.Fatalf("find account: %v", err)
				}
				if err := testCase.land(ctx, auth.store, account, session, winner); err != nil {
					t.Fatalf("the winning write: %v", err)
				}
			}}

			code := security.GenerateTOTPCode(secret, later.UTC().Unix()/security.TOTPStepSeconds)
			plain, err := auth.RegenerateRecoveryCode(ctx, accountID, StepUp{SessionTokenHash: session, CurrentPassword: "correct horse battery staple"}, code)
			if !errors.Is(err, testCase.want) || plain != "" {
				t.Fatalf("got code %q and error %v, want %v", plain, err, testCase.want)
			}
			account, err := auth.store.FindAccountByID(ctx, accountID)
			if err != nil {
				t.Fatalf("reload account: %v", err)
			}
			if account.RecoveryCodeHash != winner {
				t.Fatal("the lost regeneration replaced the stored code")
			}
		})
	}
}

// The client's wrong-code count survives a right code whose session was never
// written, and that right code is not counted as a wrong one.
func TestSignInCountIsClearedOnlyOnceTheSessionIsWritten(t *testing.T) {
	auth, totp, dbPath, now := newFileBackedTOTPServices(t)
	accountID, _, secret, _ := enrollTOTP(t, auth, totp, now)
	ctx := fromClient("203.0.113.1")
	client, account := totpBudgetKeys(totpPurposeSignIn, "203.0.113.1", accountID)
	at := now.Add(security.TOTPStepSeconds * time.Second)
	setTOTPClock(auth, totp, at)
	spendSignInBudget(t, totp, ctx, accountID, wrongTOTPCode(t, secret, at), 2)

	requireCounts := func(when string, wantClient, wantAccount int) {
		t.Helper()
		if gotClient, gotAccount := bucketCount(totp, client), bucketCount(totp, account); gotClient != wantClient || gotAccount != wantAccount {
			t.Fatalf("%s: client %d, account %d, want %d and %d", when, gotClient, gotAccount, wantClient, wantAccount)
		}
	}
	verify := func() error {
		_, err := totp.VerifyChallenge(ctx, freshChallengeID(t, totp, accountID),
			security.GenerateTOTPCode(secret, at.UTC().Unix()/security.TOTPStepSeconds))
		return err
	}

	execRawSQL(t, dbPath, `CREATE TRIGGER fail_session_insert BEFORE INSERT ON sessions
		BEGIN SELECT RAISE(ABORT, 'session fault'); END`)
	requireErrorContaining(t, verify(), "session fault")
	requireCounts("after the failed write", 2, 2)

	execRawSQL(t, dbPath, `DROP TRIGGER fail_session_insert`)
	at = at.Add(security.TOTPStepSeconds * time.Second)
	setTOTPClock(auth, totp, at)
	if err := verify(); err != nil {
		t.Fatalf("sign in once the store recovers: %v", err)
	}
	requireCounts("after the sign-in", 0, 2)
}

// A sign-in that upgrades the hash of the same password during a password
// change does not make the right current password wrong; a hash of another
// password still does.
func TestChangePasswordRetriesOnceOverAHashUpgrade(t *testing.T) {
	const password, newPassword = "correct horse battery staple", "a different long passphrase"
	for _, testCase := range []struct {
		name   string
		landed string
		want   error
	}{
		{"same password", password, nil},
		{"another password", "someone else's long passphrase", ErrInvalidCurrentPassword},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			store := openTestStore(t)
			auth := NewAuthService(store, 24*time.Hour)
			ctx := context.Background()
			registered, err := auth.Register(ctx, "legacy@example.com", password)
			if err != nil {
				t.Fatalf("register: %v", err)
			}
			legacy := seedLegacyPasswordHash(t, store, registered.AccountID, password)
			landed, err := security.HashPassword(testCase.landed)
			if err != nil {
				t.Fatalf("hash: %v", err)
			}
			auth.hashPassword = func(p string) (string, error) {
				if err := store.UpgradeAccountPasswordHash(ctx, registered.AccountID, legacy, landed); err != nil {
					t.Fatalf("the concurrent write: %v", err)
				}
				return security.HashPassword(p)
			}

			_, err = auth.ChangePassword(ctx, registered.AccountID, security.HashToken(registered.SessionToken), password, newPassword, "")
			if !errors.Is(err, testCase.want) {
				t.Fatalf("got %v, want %v", err, testCase.want)
			}
			account, err := store.FindAccountByID(ctx, registered.AccountID)
			if err != nil {
				t.Fatalf("reload account: %v", err)
			}
			if changed := security.ComparePasswordHash(account.PasswordHash, newPassword) == nil; changed != (testCase.want == nil) {
				t.Fatalf("new password stored: %v", changed)
			}
		})
	}
}
