package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

var rotationCleanupTables = []string{"totp_challenges", "sessions", "password_reset_tokens"}

func requireRecoveryHash(t *testing.T, store *Store, accountID, want string) {
	t.Helper()
	account, err := store.FindAccountByID(context.Background(), accountID)
	if err != nil {
		t.Fatalf("find account %s: %v", accountID, err)
	}
	if account.RecoveryCodeHash != want {
		t.Fatalf("recovery hash of %s: got %q, want %q", accountID, account.RecoveryCodeHash, want)
	}
}

func TestUpdateAccountRecoveryCodeHashRevokesEverySession(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	expires := time.Now().UTC().Add(30 * time.Minute)
	seedResetAccount(t, store, "target", expires)
	seedBindingSession(t, store, "target", "target-second-session-hash")
	seedResetAccount(t, store, "bystander", expires)

	if err := store.UpdateAccountRecoveryCodeHash(
		ctx, "target", "target-session-hash", "old-recovery-hash", "old-password-hash", "new-recovery-hash",
	); err != nil {
		t.Fatalf("rotate the recovery code: %v", err)
	}

	requireRecoveryHash(t, store, "target", "new-recovery-hash")
	requireRecoveryHash(t, store, "bystander", "old-recovery-hash")
	for _, table := range rotationCleanupTables {
		if n := countRows(t, store, table, "target"); n != 0 {
			t.Errorf("%s rows of the rotated account: got %d, want 0", table, n)
		}
		if n := countRows(t, store, table, "bystander"); n != 1 {
			t.Errorf("%s rows of another account: got %d, want 1", table, n)
		}
	}
	account, err := store.FindAccountByID(ctx, "target")
	if err != nil {
		t.Fatalf("find account: %v", err)
	}
	if account.PasswordHash != "old-password-hash" || !account.TOTPEnabled {
		t.Fatal("a rotation must leave the password and TOTP as they are")
	}
}

func TestUpdateAccountRecoveryCodeHashRefusalRevokesNothing(t *testing.T) {
	for _, testCase := range []struct {
		name, session, recoveryHash, passwordHash string
		want                                      error
	}{
		{"recovery code moved", "target-session-hash", "stale-recovery-hash", "old-password-hash", ErrConflict},
		{"password moved", "target-session-hash", "old-recovery-hash", "stale-password-hash", ErrPasswordChanged},
		{"session of another account", "bystander-session-hash", "old-recovery-hash", "old-password-hash", ErrSessionRevoked},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			store := openTestStore(t)
			expires := time.Now().UTC().Add(30 * time.Minute)
			seedResetAccount(t, store, "target", expires)
			seedResetAccount(t, store, "bystander", expires)

			err := store.UpdateAccountRecoveryCodeHash(
				context.Background(), "target", testCase.session, testCase.recoveryHash, testCase.passwordHash, "new-recovery-hash",
			)
			if !errors.Is(err, testCase.want) {
				t.Fatalf("got %v, want %v", err, testCase.want)
			}

			requireRecoveryHash(t, store, "target", "old-recovery-hash")
			for _, accountID := range []string{"target", "bystander"} {
				for _, table := range rotationCleanupTables {
					if n := countRows(t, store, table, accountID); n != 1 {
						t.Errorf("%s rows of %s after a refusal: got %d, want 1", table, accountID, n)
					}
				}
			}
		})
	}
}

// The plaintext code is handed out only after the commit, so a cleanup that
// fails must leave the old code and the sessions in force.
func TestUpdateAccountRecoveryCodeHashRollsBackWhenTheCleanupFails(t *testing.T) {
	for _, blocked := range rotationCleanupTables {
		t.Run(blocked, func(t *testing.T) {
			store := openTestStore(t)
			seedResetAccount(t, store, "target", time.Now().UTC().Add(30*time.Minute))
			if _, err := store.db.Exec(
				`CREATE TRIGGER block_cleanup BEFORE DELETE ON ` + blocked + ` BEGIN SELECT RAISE(ABORT, 'blocked'); END`, // #nosec G202 -- blocked is a test-fixture constant
			); err != nil {
				t.Fatalf("create trigger: %v", err)
			}

			if err := store.UpdateAccountRecoveryCodeHash(
				context.Background(), "target", "target-session-hash", "old-recovery-hash", "old-password-hash", "new-recovery-hash",
			); err == nil {
				t.Fatal("expected the failed cleanup to fail the rotation")
			}

			requireRecoveryHash(t, store, "target", "old-recovery-hash")
			for _, table := range rotationCleanupTables {
				if n := countRows(t, store, table, "target"); n != 1 {
					t.Errorf("%s rows after the rollback: got %d, want 1", table, n)
				}
			}
		})
	}
}
