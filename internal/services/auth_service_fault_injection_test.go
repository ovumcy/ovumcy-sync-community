package services

// Fault-injection and edge-case coverage for internal/services/auth_service.go
// (residual coverage debt: the internal/db and internal/services fault-injection
// idioms — openFileBackedTestStore + dropTable, established for the db package
// in internal/db/fault_injection_test.go — had never been applied to
// AuthService's own methods). No production code changes; every technique
// here matches an existing precedent elsewhere in the suite (closed-store,
// dropped table, and raw-row corruption via a second connection).

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// TestRegisterSurfacesCreateSessionStoreError exercises createSession's
// store.CreateSession generic-error branch AND Register's own wrapper around
// it in one shot: CreateAccount (the earlier call, on "accounts") succeeds
// since only "sessions" is dropped, so Register reaches createSession before
// failing.
func TestRegisterSurfacesCreateSessionStoreError(t *testing.T) {
	store, dbPath := openFileBackedTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	dropTable(t, dbPath, "sessions")

	_, err := service.Register(context.Background(), "owner@example.com", "correct horse battery staple")
	if err == nil {
		t.Fatal("expected Register to fail when the sessions table is dropped")
	}
	if !strings.Contains(err.Error(), "insert session") {
		t.Fatalf("expected the session-creation store error to surface, got %v", err)
	}
	// The account insert rolled back with the session: the login is still
	// free, so a retry reaches the session insert again instead of colliding.
	_, err = service.Register(context.Background(), "owner@example.com", "correct horse battery staple")
	if errors.Is(err, ErrRegistrationFailed) {
		t.Fatal("a failed registration left its account behind")
	}
}

// TestLoginSurfacesTOTPChallengeIssueStoreError exercises IssueChallenge's
// supersede-delete error AND Login's own wrapper around
// IssueChallenge's returned error in one shot.
func TestLoginSurfacesTOTPChallengeIssueStoreError(t *testing.T) {
	store, dbPath := openFileBackedTestStore(t)
	auth := NewAuthService(store, 24*time.Hour)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	totp := NewTOTPService(store, auth, key, "ovumcy-sync-community-test")
	auth.AttachTOTPChallengeIssuer(totp)

	ctx := context.Background()
	const password = "correct horse battery staple"
	registered, err := auth.Register(ctx, "owner@example.com", password)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	start, err := totp.StartEnrollment(ctx, registered.AccountID, StepUp{SessionTokenHash: security.HashToken(registered.SessionToken), CurrentPassword: password})
	if err != nil {
		t.Fatalf("StartEnrollment: %v", err)
	}
	secret, err := security.DecodeTOTPSecretBase32(start.SecretBase32)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	step := time.Now().UTC().Unix() / security.TOTPStepSeconds
	code := security.GenerateTOTPCode(secret, step)
	if _, err := totp.CompleteEnrollment(ctx, registered.AccountID, security.HashToken(registered.SessionToken), code); err != nil {
		t.Fatalf("CompleteEnrollment: %v", err)
	}

	dropTable(t, dbPath, "totp_challenges")

	_, err = auth.Login(ctx, "owner@example.com", password)
	if err == nil {
		t.Fatal("expected Login to fail when the totp_challenges table is dropped")
	}
	if !strings.Contains(err.Error(), "delete totp challenges for account") {
		t.Fatalf("expected the challenge-issuance store error to surface, got %v", err)
	}
}

// TestRevokeWithBadAsOfSurfacesTheDeleteStoreError: a bad as_of still deletes
// the sessions, and a store fault on that delete is reported as the fault, not
// masked as ErrInvalidManagedInstant.
func TestRevokeWithBadAsOfSurfacesTheDeleteStoreError(t *testing.T) {
	store := openTestStore(t)
	bridge := NewManagedBridgeService(store, NewAuthService(store, 24*time.Hour))
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	future := time.Now().UTC().Add(24 * time.Hour)
	err := bridge.RevokeManagedAccountSessionsAsOf(context.Background(), "managed-account-01", &future)
	if err == nil || errors.Is(err, ErrInvalidManagedInstant) {
		t.Fatalf("expected the delete's store error, got %v", err)
	}
}

// TestAuthenticateSurfacesFindSessionStoreError exercises
// FindSessionByTokenHash's generic (non-ErrNotFound) branch: it is
// Authenticate's first store call, so closing the store faults it directly.
func TestAuthenticateSurfacesFindSessionStoreError(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	_, err := service.Authenticate(context.Background(), "any-session-token")
	if err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected a store-failure error, not ErrUnauthorized, got %v", err)
	}
}

// The clock is read between the session lookup and the touch, so a clock that
// cancels the request is a client that hangs up right there.
func TestAClientThatHangsUpIsNoErrorInTheLog(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	result, err := service.Register(context.Background(), "owner@example.com", "correct horse battery staple")
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	var sink bytes.Buffer
	// SetDefault points the log package at the new logger too.
	previous, previousWriter, previousFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(logging.NewJSONLogger(&sink))
	t.Cleanup(func() {
		slog.SetDefault(previous)
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})
	ctx, hangUp := context.WithCancel(context.Background())
	service.now = func() time.Time {
		hangUp()
		return time.Now()
	}
	if _, err := service.Authenticate(ctx, result.SessionToken); !errors.Is(err, context.Canceled) {
		t.Fatalf("authenticate = %v, want the cancelled request", err)
	}
	if logged := sink.String(); !strings.Contains(logged, `"level":"WARN","msg":"session touch failed: `) || strings.Contains(logged, "ERROR") {
		t.Fatalf("log = %q, want the cut-short touch at WARN", logged)
	}
}

// TestAuthenticateAccountLookupEdgeCases covers the two FindAccountByID
// branches inside Authenticate, both deterministic static preconditions
// (not races): a session whose account row was deleted out from under it
// (ErrNotFound -> ErrUnauthorized), and a generic store failure once the
// accounts table itself is gone. FindSessionByTokenHash's SELECT and
// TouchSession's UPDATE (neither touches the accounts table or any FK
// column) both keep succeeding in either case — confirmed empirically:
// database/sql only defers a genuine "no such table" error to
// row.Scan()/rows.Next() for the table actually named in the query.
func TestAuthenticateAccountLookupEdgeCases(t *testing.T) {
	t.Run("account row deleted after the session was created", func(t *testing.T) {
		store, dbPath := openFileBackedTestStore(t)
		service := NewAuthService(store, 24*time.Hour)
		ctx := context.Background()

		result, err := service.Register(ctx, "owner@example.com", "correct horse battery staple")
		if err != nil {
			t.Fatalf("register: %v", err)
		}

		raw, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		if _, err := raw.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
			t.Fatalf("configure raw sqlite: %v", err)
		}
		// A raw connection has foreign_keys enforcement off by default, so
		// this delete does not cascade to the still-active session row — a
		// deterministic orphan, not a timing-dependent race.
		if _, err := raw.Exec(`DELETE FROM accounts WHERE id = ?`, result.AccountID); err != nil {
			t.Fatalf("orphan the session by deleting its account row: %v", err)
		}

		if _, err := service.Authenticate(ctx, result.SessionToken); err != ErrUnauthorized {
			t.Fatalf("expected ErrUnauthorized for an orphaned session, got %v", err)
		}
	})

	t.Run("accounts table dropped after the session was created", func(t *testing.T) {
		store, dbPath := openFileBackedTestStore(t)
		service := NewAuthService(store, 24*time.Hour)
		ctx := context.Background()

		result, err := service.Register(ctx, "owner@example.com", "correct horse battery staple")
		if err != nil {
			t.Fatalf("register: %v", err)
		}

		dropTable(t, dbPath, "accounts")

		_, err = service.Authenticate(ctx, result.SessionToken)
		if err == nil || errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expected a store-failure error, not ErrUnauthorized, got %v", err)
		}
	})
}

// TestAuthenticateProceedsWhenSessionTouchFails pins that a failed
// last_seen_at write is non-fatal: a trigger aborts only the UPDATE, the
// session lookup keeps succeeding, and the caller still gets the account.
func TestAuthenticateProceedsWhenSessionTouchFails(t *testing.T) {
	store, dbPath := openFileBackedTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	ctx := context.Background()

	result, err := service.Register(ctx, "owner@example.com", "correct horse battery staple")
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if _, err := raw.Exec(`CREATE TRIGGER fail_session_touch BEFORE UPDATE ON sessions
		BEGIN SELECT RAISE(ABORT, 'session touch refused'); END;`); err != nil {
		t.Fatalf("install failing trigger: %v", err)
	}

	account, err := service.Authenticate(ctx, result.SessionToken)
	if err != nil {
		t.Fatalf("expected the request to proceed past a failed touch, got %v", err)
	}
	if account.ID != result.AccountID {
		t.Fatalf("account = %q, want %q", account.ID, result.AccountID)
	}
}

// TestChangePasswordStoreErrors exercises ChangePassword's store-error
// branches: FindAccountByID's generic error (a closed store) and a failure in
// each table the change transaction touches, which must leave the account
// exactly as it was.
func TestChangePasswordStoreErrors(t *testing.T) {
	t.Run("closed store fails the account lookup", func(t *testing.T) {
		store := openTestStore(t)
		service := NewAuthService(store, 24*time.Hour)
		if err := store.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}

		_, err := service.ChangePassword(context.Background(), "any-account", "any-hash", "any-password", "any-new-password", "")
		if err == nil || errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expected a store-failure error, not ErrUnauthorized, got %v", err)
		}
	})

	// The change and its cleanup share one transaction: a failure anywhere in
	// it leaves the old password working and the other sessions alive.
	for _, tc := range []struct{ table, wantErr string }{
		{"sessions", "change account password"},
		{"password_reset_tokens", "clean up on password change"},
		{"totp_challenges", "clean up on password change"},
	} {
		t.Run(tc.table+" table dropped changes nothing", func(t *testing.T) {
			store, dbPath := openFileBackedTestStore(t)
			service := NewAuthService(store, 24*time.Hour)
			ctx := context.Background()
			const password = "correct horse battery staple"

			result, err := service.Register(ctx, "owner@example.com", password)
			if err != nil {
				t.Fatalf("register: %v", err)
			}
			other, err := service.Login(ctx, "owner@example.com", password)
			if err != nil {
				t.Fatalf("login: %v", err)
			}

			dropTable(t, dbPath, tc.table)

			_, err = service.ChangePassword(ctx, result.AccountID, security.HashToken(result.SessionToken), password, "a brand new password", "")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected %q to surface, got %v", tc.wantErr, err)
			}
			if _, err := verifyStepUpPassword(ctx, store, result.AccountID, password); err != nil {
				t.Fatalf("expected the old password to keep working: %v", err)
			}
			if tc.table != "sessions" {
				if _, err := store.FindSessionByTokenHash(ctx, security.HashToken(other.SessionToken)); err != nil {
					t.Fatalf("expected the other session kept after the rollback: %v", err)
				}
			}
		})
	}
}

// TestChangePasswordRefusesAfterTheCallersSessionWasRevoked revokes the
// caller's session during ChangePassword's hash step (what a TOTP enrollment
// elsewhere does): the change must not land and must not delete the owner's
// other sessions.
func TestChangePasswordRefusesAfterTheCallersSessionWasRevoked(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	ctx := context.Background()
	const password = "correct horse battery staple"

	attacker, err := service.Register(ctx, "owner@example.com", password)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	owner, err := service.Login(ctx, "owner@example.com", password)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	service.hashPassword = func(p string) (string, error) {
		if _, err := store.DeleteSessionByTokenHash(ctx, security.HashToken(attacker.SessionToken)); err != nil {
			t.Fatalf("revoke the caller's session: %v", err)
		}
		return security.HashPassword(p)
	}

	_, err = service.ChangePassword(ctx, attacker.AccountID, security.HashToken(attacker.SessionToken), password, "a brand new password", "")
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for a revoked caller session, got %v", err)
	}
	if _, err := verifyStepUpPassword(ctx, store, attacker.AccountID, password); err != nil {
		t.Fatalf("expected the password unchanged: %v", err)
	}
	if _, err := store.FindSessionByTokenHash(ctx, security.HashToken(owner.SessionToken)); err != nil {
		t.Fatalf("expected the owner's session kept: %v", err)
	}
}

// TestChangePasswordRefusesAStaleVerifiedHash lands a reset-style hash change
// between ChangePassword's verify and its write: the change must refuse
// rather than overwrite it, and leave the other session alive.
func TestChangePasswordRefusesAStaleVerifiedHash(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	ctx := context.Background()
	const password = "correct horse battery staple"

	first, err := service.Register(ctx, "owner@example.com", password)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	other, err := service.Login(ctx, "owner@example.com", password)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	service.hashPassword = func(p string) (string, error) {
		if err := store.UpdateAccountPasswordHash(ctx, first.AccountID, "hash-written-by-a-concurrent-reset"); err != nil {
			t.Fatalf("concurrent change: %v", err)
		}
		return security.HashPassword(p)
	}

	_, err = service.ChangePassword(ctx, first.AccountID, security.HashToken(first.SessionToken), password, "a brand new password", "")
	if !errors.Is(err, ErrInvalidCurrentPassword) {
		t.Fatalf("expected ErrInvalidCurrentPassword for a stale verify, got %v", err)
	}
	account, err := store.FindAccountByID(ctx, first.AccountID)
	if err != nil {
		t.Fatalf("reload account: %v", err)
	}
	if account.PasswordHash != "hash-written-by-a-concurrent-reset" {
		t.Fatal("a stale change overwrote the concurrent hash")
	}
	if _, err := store.FindSessionByTokenHash(ctx, security.HashToken(other.SessionToken)); err != nil {
		t.Fatalf("a refused change must not revoke sessions: %v", err)
	}
}

// TestForgotPasswordStoreErrors exercises ForgotPassword's two remaining
// store-error branches: FindAccountByLogin's generic error (its first store
// call) and UpsertPasswordResetToken's generic error (a different table,
// dropped alone).
func TestForgotPasswordStoreErrors(t *testing.T) {
	t.Run("closed store fails the account lookup", func(t *testing.T) {
		store := openTestStore(t)
		service := NewAuthService(store, 24*time.Hour)
		if err := store.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}

		_, err := service.ForgotPassword(context.Background(), "owner@example.com", "any-recovery-code")
		if err == nil || errors.Is(err, ErrInvalidRecoveryCredentials) {
			t.Fatalf("expected a store-failure error, not ErrInvalidRecoveryCredentials, got %v", err)
		}
	})

	t.Run("password_reset_tokens table dropped fails the upsert", func(t *testing.T) {
		store, dbPath := openFileBackedTestStore(t)
		service := NewAuthService(store, 24*time.Hour)
		ctx := context.Background()

		result, err := service.Register(ctx, "owner@example.com", "correct horse battery staple")
		if err != nil {
			t.Fatalf("register: %v", err)
		}

		dropTable(t, dbPath, "password_reset_tokens")

		_, err = service.ForgotPassword(ctx, "owner@example.com", result.RecoveryCode)
		if err == nil {
			t.Fatal("expected ForgotPassword to fail when the password_reset_tokens table is dropped")
		}
		if !strings.Contains(err.Error(), "upsert password reset token") {
			t.Fatalf("expected the reset-token upsert store error to surface, got %v", err)
		}
	})
}

// TestResetPasswordRejectsEmptyToken is a trivial, pure-logic case: an
// empty/whitespace-only reset token must be rejected before any store call.
func TestResetPasswordRejectsEmptyToken(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)

	if _, err := service.ResetPassword(context.Background(), "   ", "a brand new password"); err != ErrInvalidResetToken {
		t.Fatalf("expected ErrInvalidResetToken for an empty token, got %v", err)
	}
}

// TestResetPasswordSurfacesConsumeTokenStoreError exercises
// ConsumePasswordResetToken's generic (non-ErrNotFound) branch: it is
// ResetPassword's first store call after the trivial empty-token check, so
// closing the store faults it directly.
func TestResetPasswordSurfacesConsumeTokenStoreError(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	_, err := service.ResetPassword(context.Background(), "any-reset-token", "a brand new password")
	if err == nil || errors.Is(err, ErrInvalidResetToken) {
		t.Fatalf("expected a store-failure error, not ErrInvalidResetToken, got %v", err)
	}
}

// resetPasswordFixture registers an account, issues a forgot-password reset
// token for it, and returns everything a ResetPassword fault-injection test
// needs to reach the account-write steps.
func resetPasswordFixture(t *testing.T, service *AuthService) (accountID, resetToken string) {
	t.Helper()
	ctx := context.Background()

	registered, err := service.Register(ctx, "owner@example.com", "correct horse battery staple")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	forgot, err := service.ForgotPassword(ctx, "owner@example.com", registered.RecoveryCode)
	if err != nil {
		t.Fatalf("forgot password: %v", err)
	}
	return registered.AccountID, forgot.ResetToken
}

// TestResetPasswordAccountUpdateEdgeCases covers ResetPassword's account
// branches: a token whose account row was deleted after issuance (ErrNotFound
// -> ErrInvalidResetToken, a deterministic static precondition, not a race),
// and a generic store failure once the accounts table itself is gone.
func TestResetPasswordAccountUpdateEdgeCases(t *testing.T) {
	t.Run("account row deleted after the reset token was issued", func(t *testing.T) {
		store, dbPath := openFileBackedTestStore(t)
		service := NewAuthService(store, 24*time.Hour)
		accountID, resetToken := resetPasswordFixture(t, service)

		raw, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		if _, err := raw.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
			t.Fatalf("configure raw sqlite: %v", err)
		}
		if _, err := raw.Exec(`DELETE FROM accounts WHERE id = ?`, accountID); err != nil {
			t.Fatalf("orphan the reset token by deleting its account row: %v", err)
		}

		if _, err := service.ResetPassword(context.Background(), resetToken, "a brand new password"); err != ErrInvalidResetToken {
			t.Fatalf("expected ErrInvalidResetToken for an orphaned reset token, got %v", err)
		}
	})

	t.Run("accounts table dropped before the call", func(t *testing.T) {
		store, dbPath := openFileBackedTestStore(t)
		service := NewAuthService(store, 24*time.Hour)
		_, resetToken := resetPasswordFixture(t, service)

		dropTable(t, dbPath, "accounts")

		_, err := service.ResetPassword(context.Background(), resetToken, "a brand new password")
		if err == nil || errors.Is(err, ErrInvalidResetToken) {
			t.Fatalf("expected a store-failure error, not ErrInvalidResetToken, got %v", err)
		}
	})
}

// TestResetPasswordCleanupFailureChangesNothing drops one cleanup table at a
// time so the reset fails after the account write, and checks the whole reset
// rolled back: the password and recovery hashes are the old ones and the token
// is still unconsumed, so the owner can retry with it.
func TestResetPasswordCleanupFailureChangesNothing(t *testing.T) {
	for _, table := range []string{"totp_challenges", "sessions"} {
		t.Run(table+" table dropped", func(t *testing.T) {
			store, dbPath := openFileBackedTestStore(t)
			service := NewAuthService(store, 24*time.Hour)
			accountID, resetToken := resetPasswordFixture(t, service)
			before, err := store.FindAccountByID(context.Background(), accountID)
			if err != nil {
				t.Fatalf("find account: %v", err)
			}

			dropTable(t, dbPath, table)

			_, err = service.ResetPassword(context.Background(), resetToken, "a brand new password")
			if err == nil {
				t.Fatalf("expected ResetPassword to fail when the %s table is dropped", table)
			}
			if !strings.Contains(err.Error(), "delete "+table+" on reset") {
				t.Fatalf("expected the %s cleanup error to surface, got %v", table, err)
			}

			after, err := store.FindAccountByID(context.Background(), accountID)
			if err != nil {
				t.Fatalf("find account after failed reset: %v", err)
			}
			if after.PasswordHash != before.PasswordHash || after.RecoveryCodeHash != before.RecoveryCodeHash {
				t.Fatal("a failed reset must leave the password and recovery hashes unchanged")
			}

			raw, err := sql.Open("sqlite", dbPath)
			if err != nil {
				t.Fatalf("open raw sqlite: %v", err)
			}
			t.Cleanup(func() { _ = raw.Close() })
			var consumed sql.NullString
			if err := raw.QueryRow(
				`SELECT consumed_at FROM password_reset_tokens WHERE account_id = ?`,
				accountID,
			).Scan(&consumed); err != nil {
				t.Fatalf("read reset token: %v", err)
			}
			if consumed.Valid {
				t.Fatal("a failed reset must leave the reset token unconsumed for a retry")
			}
		})
	}
}

// TestRegenerateRecoveryCodeStoreErrors covers the trivial unknown-account
// case (no test elsewhere exercises it) and the generic account-lookup
// store error (its first store call, isolated with a closed store).
func TestRegenerateRecoveryCodeStoreErrors(t *testing.T) {
	t.Run("unknown account", func(t *testing.T) {
		store := openTestStore(t)
		service := NewAuthService(store, 24*time.Hour)

		if _, err := service.RegenerateRecoveryCode(context.Background(), "missing-account", StepUp{SessionTokenHash: "any-session", CurrentPassword: "any-password"}, ""); err != ErrUnauthorized {
			t.Fatalf("expected ErrUnauthorized for an unknown account, got %v", err)
		}
	})

	t.Run("closed store fails the account lookup", func(t *testing.T) {
		store := openTestStore(t)
		service := NewAuthService(store, 24*time.Hour)
		if err := store.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}

		_, err := service.RegenerateRecoveryCode(context.Background(), "any-account", StepUp{SessionTokenHash: "any-session", CurrentPassword: "any-password"}, "")
		if err == nil || errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expected a store-failure error, not ErrUnauthorized, got %v", err)
		}
	})

	t.Run("reset tokens table dropped fails token cleanup", func(t *testing.T) {
		store, dbPath := openFileBackedTestStore(t)
		service := NewAuthService(store, 24*time.Hour)
		ctx := context.Background()
		const password = "correct horse battery staple"

		registered, err := service.Register(ctx, "owner@example.com", password)
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		before, err := store.FindAccountByID(ctx, registered.AccountID)
		if err != nil {
			t.Fatalf("find account: %v", err)
		}
		dropTable(t, dbPath, "password_reset_tokens")

		if _, err := service.RegenerateRecoveryCode(ctx, registered.AccountID, StepUp{SessionTokenHash: security.HashToken(registered.SessionToken), CurrentPassword: password}, ""); err == nil {
			t.Fatal("expected the reset-token cleanup failure to surface")
		}
		after, err := store.FindAccountByID(ctx, registered.AccountID)
		if err != nil {
			t.Fatalf("find account after failed rotation: %v", err)
		}
		if after.RecoveryCodeHash != before.RecoveryCodeHash {
			t.Fatal("a failed cleanup must roll the rotation back; the hash changed")
		}
	})
}

// TestRevokeSessionSurfacesStoreError exercises RevokeSession's generic
// (non-ErrNotFound) branch: DeleteSessionByTokenHash is the only store call
// this method makes, so dropping the sessions table faults it directly.
func TestRevokeSessionSurfacesStoreError(t *testing.T) {
	store, dbPath := openFileBackedTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	dropTable(t, dbPath, "sessions")

	_, err := service.RevokeSession(context.Background(), "any-session-token")
	if err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected a store-failure error, not ErrUnauthorized, got %v", err)
	}
}

// TestCreateSessionForUnlapsedManagedAccountSurfacesStoreError exercises the
// guarded insert's generic-error branch: a store failure is surfaced, never
// mistaken for a lapse.
func TestCreateSessionForUnlapsedManagedAccountSurfacesStoreError(t *testing.T) {
	store := openTestStore(t)
	service := NewAuthService(store, 24*time.Hour)
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	_, err := service.CreateSessionForUnlapsedManagedAccount(context.Background(), "managedacct1234")
	if err == nil || errors.Is(err, ErrManagedAccountLapsed) {
		t.Fatalf("expected a store-failure error, not ErrManagedAccountLapsed, got %v", err)
	}
}
