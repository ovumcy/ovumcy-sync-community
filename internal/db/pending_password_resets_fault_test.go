package db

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

// requireErrorContaining fails unless err is non-nil and names the wrapped
// step: the proof the operation stopped at the branch under test, not earlier.
func requireErrorContaining(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("expected an error naming %q, got %v", want, err)
	}
}

// seedHoldCandidate enrolls TOTP on a seeded account and gives it a live reset
// token, the state HoldPasswordReset claims.
func seedHoldCandidate(t *testing.T, store *Store, accountID string, tokenHash string, now time.Time) models.Account {
	t.Helper()
	ctx := context.Background()
	account := seedFaultInjectionAccount(t, store, accountID)
	if _, err := store.db.ExecContext(ctx, `UPDATE accounts SET totp_enabled = 1 WHERE id = ?`, accountID); err != nil {
		t.Fatalf("enable totp: %v", err)
	}
	if err := store.UpsertPasswordResetToken(ctx, models.PasswordResetToken{
		AccountID: accountID,
		TokenHash: tokenHash,
		CreatedAt: now,
		ExpiresAt: now.Add(30 * time.Minute),
	}, account.RecoveryCodeHash); err != nil {
		t.Fatalf("seed reset token: %v", err)
	}
	return account
}

// seedLiveSession gives the account one live session and returns its token hash.
func seedLiveSession(t *testing.T, store *Store, accountID string) string {
	t.Helper()
	now := time.Now().UTC()
	hash := "session-hash-" + accountID
	if _, err := store.CreateSession(context.Background(), models.Session{
		ID: "session-" + accountID, AccountID: accountID, TokenHash: hash,
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	return hash
}

// dropAccountsSecretColumn removes accounts.totp_secret_encrypted, the one
// posture input no other query on these paths names, so only the posture read
// starts failing.
func dropAccountsSecretColumn(t *testing.T, dbPath string) {
	t.Helper()
	execRawSQL(t, dbPath, `ALTER TABLE accounts DROP COLUMN totp_secret_encrypted`)
}

func TestReadAccountPostureReportsAMissingAccount(t *testing.T) {
	store := openTestStore(t)
	if _, _, err := readAccountPosture(context.Background(), store.db, "no-such-account"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a missing account: got %v, want ErrNotFound", err)
	}
}

func TestUpgradeAccountPasswordHashSurfacesRebindFailures(t *testing.T) {
	t.Run("closed store fails at begin", func(t *testing.T) {
		store := openTestStore(t)
		if err := store.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
		err := store.UpgradeAccountPasswordHash(context.Background(), "any", "old", "new")
		requireErrorContaining(t, err, "begin upgrade account password hash")
	})

	t.Run("dropped pending table fails the rebind and keeps the old hash", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedFaultInjectionAccount(t, store, "account-rebind")
		dropTable(t, dbPath, "pending_password_resets")

		err := store.UpgradeAccountPasswordHash(context.Background(), account.ID, account.PasswordHash, "upgraded-hash")
		requireErrorContaining(t, err, "rebind pending password reset")

		after, findErr := store.FindAccountByID(context.Background(), account.ID)
		if findErr != nil {
			t.Fatalf("find: %v", findErr)
		}
		if after.PasswordHash != account.PasswordHash {
			t.Fatal("a failed rebind must roll the hash upgrade back")
		}
	})
}

func TestReplaceTOTPSecretCiphertextSurfacesRebindFailures(t *testing.T) {
	t.Run("update failure inside the transaction", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedFaultInjectionAccount(t, store, "account-rewrap-fail")
		execRawSQL(t, dbPath, `UPDATE accounts SET totp_secret_encrypted = 'old-wrap' WHERE id = 'account-rewrap-fail'`)
		execRawSQL(t, dbPath, `CREATE TRIGGER fail_rewrap BEFORE UPDATE OF totp_secret_encrypted ON accounts BEGIN SELECT RAISE(ABORT, 'injected'); END`)
		ok, err := store.ReplaceTOTPSecretCiphertext(context.Background(), account.ID, "old-wrap", "new")
		if ok {
			t.Fatal("a failed update must not report a replacement")
		}
		requireErrorContaining(t, err, "replace totp secret ciphertext")
	})

	t.Run("dropped pending table fails the rebind and keeps the old ciphertext", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedFaultInjectionAccount(t, store, "account-rewrap-rebind")
		execRawSQL(t, dbPath, `UPDATE accounts SET totp_secret_encrypted = 'old-wrap' WHERE id = 'account-rewrap-rebind'`)
		dropTable(t, dbPath, "pending_password_resets")

		ok, err := store.ReplaceTOTPSecretCiphertext(context.Background(), account.ID, "old-wrap", "new-wrap")
		if ok {
			t.Fatal("a failed rebind must not report a replacement")
		}
		requireErrorContaining(t, err, "rebind pending password reset")

		after, findErr := store.FindAccountByID(context.Background(), account.ID)
		if findErr != nil {
			t.Fatalf("find: %v", findErr)
		}
		if after.TOTPSecretEncrypted != "old-wrap" {
			t.Fatal("a failed rebind must roll the rewrap back")
		}
	})
}

func TestHoldPasswordResetSurfacesStoreFailures(t *testing.T) {
	now := time.Now().UTC()
	effective := now.Add(48 * time.Hour)

	t.Run("closed store fails at begin", func(t *testing.T) {
		store := openTestStore(t)
		if err := store.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
		err := store.HoldPasswordReset(context.Background(), "tok", now, "a", "p", "r", effective)
		requireErrorContaining(t, err, "begin hold password reset")
	})

	t.Run("a dead token is not found", func(t *testing.T) {
		store := openTestStore(t)
		err := store.HoldPasswordReset(context.Background(), "no-such-token", now, "a", "p", "r", effective)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("got %v, want ErrNotFound", err)
		}
	})

	t.Run("dropped token table fails the claim", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		seedHoldCandidate(t, store, "account-claim", "tok-claim", now)
		dropTable(t, dbPath, "password_reset_tokens")
		err := store.HoldPasswordReset(context.Background(), "tok-claim", now, "account-claim", "p", "r", effective)
		requireErrorContaining(t, err, "consume password reset token")
	})

	t.Run("another account's token conflicts and stays live", func(t *testing.T) {
		store := openTestStore(t)
		seedHoldCandidate(t, store, "account-owner", "tok-owner", now)
		err := store.HoldPasswordReset(context.Background(), "tok-owner", now, "account-other", "p", "r", effective)
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("got %v, want ErrConflict", err)
		}
		if _, err := store.ResetTokenAccountID(context.Background(), "tok-owner", now); err != nil {
			t.Fatalf("the conflicting claim must roll back and leave the token live: %v", err)
		}
	})

	t.Run("an account without TOTP conflicts and holds nothing", func(t *testing.T) {
		store := openTestStore(t)
		account := seedHoldCandidate(t, store, "account-plain", "tok-plain", now)
		if _, err := store.db.ExecContext(context.Background(), `UPDATE accounts SET totp_enabled = 0 WHERE id = ?`, account.ID); err != nil {
			t.Fatalf("disable totp: %v", err)
		}
		err := store.HoldPasswordReset(context.Background(), "tok-plain", now, account.ID, "p", "r", effective)
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("got %v, want ErrConflict", err)
		}
		if _, err := store.FindPendingPasswordReset(context.Background(), account.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("nothing may be held: %v", err)
		}
	})

	t.Run("a failing posture read surfaces", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHoldCandidate(t, store, "account-posture", "tok-posture", now)
		dropAccountsSecretColumn(t, dbPath)
		err := store.HoldPasswordReset(context.Background(), "tok-posture", now, account.ID, "p", "r", effective)
		requireErrorContaining(t, err, "read account posture")
	})

	t.Run("dropped pending table fails the store of the hold", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHoldCandidate(t, store, "account-store", "tok-store", now)
		dropTable(t, dbPath, "pending_password_resets")
		err := store.HoldPasswordReset(context.Background(), "tok-store", now, account.ID, "p", "r", effective)
		requireErrorContaining(t, err, "store pending password reset")
	})

	t.Run("a refused token delete rolls the hold back", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHoldCandidate(t, store, "account-delete", "tok-delete", now)
		failDeletesOn(t, dbPath, "password_reset_tokens")
		err := store.HoldPasswordReset(context.Background(), "tok-delete", now, account.ID, "p", "r", effective)
		requireErrorContaining(t, err, "delete reset tokens on hold")
		if _, err := store.FindPendingPasswordReset(context.Background(), account.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a failed hold must leave nothing held: %v", err)
		}
	})
}

func TestFindPendingPasswordResetSurfacesStoreFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("dropped pending table", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		dropTable(t, dbPath, "pending_password_resets")
		_, err := store.FindPendingPasswordReset(ctx, "any")
		requireErrorContaining(t, err, "find pending password reset")
	})

	t.Run("failing posture read", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHeldReset(t, store, "account-find-posture")
		dropAccountsSecretColumn(t, dbPath)
		_, err := store.FindPendingPasswordReset(ctx, account.ID)
		requireErrorContaining(t, err, "read account posture")
	})

	t.Run("unparseable requested_at", func(t *testing.T) {
		store := openTestStore(t)
		account := seedHeldReset(t, store, "account-find-requested")
		if _, err := store.db.ExecContext(ctx, `UPDATE pending_password_resets SET requested_at = 'garbage' WHERE account_id = ?`, account.ID); err != nil {
			t.Fatalf("corrupt: %v", err)
		}
		_, err := store.FindPendingPasswordReset(ctx, account.ID)
		requireErrorContaining(t, err, "parse pending reset requested_at")
	})

	t.Run("unparseable effective_at", func(t *testing.T) {
		store := openTestStore(t)
		account := seedHeldReset(t, store, "account-find-effective")
		if _, err := store.db.ExecContext(ctx, `UPDATE pending_password_resets SET effective_at = 'garbage' WHERE account_id = ?`, account.ID); err != nil {
			t.Fatalf("corrupt: %v", err)
		}
		_, err := store.FindPendingPasswordReset(ctx, account.ID)
		requireErrorContaining(t, err, "parse pending reset effective_at")
	})
}

func TestApplyDuePendingPasswordResetSurfacesStoreFailures(t *testing.T) {
	ctx := context.Background()
	due := time.Now().UTC().Add(72 * time.Hour)

	t.Run("dropped pending table fails the pre-check", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		dropTable(t, dbPath, "pending_password_resets")
		_, err := store.ApplyDuePendingPasswordReset(ctx, "any", due)
		requireErrorContaining(t, err, "check due pending password reset")
	})

	t.Run("a held write lock fails the begin after the pre-check", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHeldReset(t, store, "account-begin")

		raw, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		conn, err := raw.Conn(ctx)
		if err != nil {
			t.Fatalf("raw connection: %v", err)
		}
		defer func() { _ = conn.Close() }()
		if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
			t.Fatalf("hold the write lock: %v", err)
		}
		defer func() { _, _ = conn.ExecContext(ctx, `ROLLBACK`) }()

		// The pre-check is a read and passes under WAL; BEGIN IMMEDIATE then
		// waits on the lock until the deadline.
		short, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		outcome, err := store.ApplyDuePendingPasswordReset(short, account.ID, due)
		requireErrorContaining(t, err, "begin apply pending password reset")
		if outcome != PendingPasswordResetNone {
			t.Fatalf("outcome = %v, want none", outcome)
		}
	})

	t.Run("a hold removed between the pre-check and the write is none", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHeldReset(t, store, "account-vanish")

		raw, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		conn, err := raw.Conn(ctx)
		if err != nil {
			t.Fatalf("raw connection: %v", err)
		}
		defer func() { _ = conn.Close() }()
		if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
			t.Fatalf("hold the write lock: %v", err)
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM pending_password_resets WHERE account_id = ?`, account.ID); err != nil {
			t.Fatalf("stage the concurrent cancel: %v", err)
		}
		// The concurrent cancel commits while the apply waits at its begin: the
		// pre-check (a snapshot read) has already seen the row.
		committed := make(chan error, 1)
		go func() {
			time.Sleep(500 * time.Millisecond)
			_, commitErr := conn.ExecContext(ctx, `COMMIT`)
			committed <- commitErr
		}()

		outcome, err := store.ApplyDuePendingPasswordReset(ctx, account.ID, due)
		if commitErr := <-committed; commitErr != nil {
			t.Fatalf("commit the concurrent cancel: %v", commitErr)
		}
		if err != nil || outcome != PendingPasswordResetNone {
			t.Fatalf("outcome = %v, err = %v; want none and no error", outcome, err)
		}
	})

	t.Run("dropped column fails the read of the held hashes", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHeldReset(t, store, "account-read")
		execRawSQL(t, dbPath, `ALTER TABLE pending_password_resets DROP COLUMN new_password_hash`)
		_, err := store.ApplyDuePendingPasswordReset(ctx, account.ID, due)
		requireErrorContaining(t, err, "read pending password reset")
	})

	t.Run("failing posture read", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHeldReset(t, store, "account-apply-posture")
		dropAccountsSecretColumn(t, dbPath)
		_, err := store.ApplyDuePendingPasswordReset(ctx, account.ID, due)
		requireErrorContaining(t, err, "read account posture")
	})

	t.Run("a refused accounts update rolls back and keeps the hold", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHeldReset(t, store, "account-update")
		failAccountsUpdates(t, dbPath)
		_, err := store.ApplyDuePendingPasswordReset(ctx, account.ID, due)
		requireErrorContaining(t, err, "apply pending password reset")
		if _, err := store.FindPendingPasswordReset(ctx, account.ID); err != nil {
			t.Fatalf("a failed apply must keep the hold: %v", err)
		}
	})

	for _, table := range []string{"totp_challenges", "sessions", "password_reset_tokens"} {
		t.Run("a refused delete on "+table, func(t *testing.T) {
			store, dbPath := newFileBackedTestStore(t)
			account := seedHeldReset(t, store, "account-delete-"+table)
			// The refusing trigger fires only when a row would be deleted.
			seedLiveSession(t, store, account.ID)
			execRawSQL(t, dbPath, `INSERT INTO totp_challenges (challenge_id_hash, account_id, created_at, expires_at) VALUES ('c1', '`+account.ID+`','2030-01-01T00:00:00Z', '2030-01-02T00:00:00Z')`)
			execRawSQL(t, dbPath, `INSERT INTO password_reset_tokens (account_id, token_hash, created_at, expires_at) VALUES ('`+account.ID+`', 'th', '2030-01-01T00:00:00Z', '2030-01-02T00:00:00Z')`)
			failDeletesOn(t, dbPath, table)
			_, err := store.ApplyDuePendingPasswordReset(ctx, account.ID, due)
			requireErrorContaining(t, err, "delete "+table+" on pending reset")
		})
	}

	t.Run("a refused delete of the hold", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHeldReset(t, store, "account-hold-delete")
		failDeletesOn(t, dbPath, "pending_password_resets")
		_, err := store.ApplyDuePendingPasswordReset(ctx, account.ID, due)
		requireErrorContaining(t, err, "delete pending password reset")
	})
}

func TestCancelPendingPasswordResetSurfacesStoreFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("closed store fails at begin", func(t *testing.T) {
		store := openTestStore(t)
		if err := store.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
		err := store.CancelPendingPasswordReset(ctx, "any", "any-session", "any-hash", "new")
		requireErrorContaining(t, err, "begin cancel pending password reset")
	})

	t.Run("a revoked session is refused", func(t *testing.T) {
		store := openTestStore(t)
		account := seedHeldReset(t, store, "account-revoked")
		if err := store.CancelPendingPasswordReset(ctx, account.ID, "no-such-session", account.PasswordHash, "new"); !errors.Is(err, ErrSessionRevoked) {
			t.Fatalf("got %v, want ErrSessionRevoked", err)
		}
	})

	t.Run("a password hash that is not the verified one keeps the hold", func(t *testing.T) {
		store := openTestStore(t)
		account := seedHeldReset(t, store, "account-moved")
		session := seedLiveSession(t, store, account.ID)
		if err := store.CancelPendingPasswordReset(ctx, account.ID, session, "an earlier hash", "new"); !errors.Is(err, ErrConflict) {
			t.Fatalf("got %v, want ErrConflict", err)
		}
		if _, err := store.FindPendingPasswordReset(ctx, account.ID); err != nil {
			t.Fatalf("the hold is gone: %v", err)
		}
		after, err := store.FindAccountByID(ctx, account.ID)
		if err != nil || after.RecoveryCodeHash != account.RecoveryCodeHash {
			t.Fatalf("the recovery code changed: %v", err)
		}
	})

	t.Run("no hold is not found", func(t *testing.T) {
		store := openTestStore(t)
		account := seedFaultInjectionAccount(t, store, "account-nohold")
		session := seedLiveSession(t, store, account.ID)
		if err := store.CancelPendingPasswordReset(ctx, account.ID, session, account.PasswordHash, "new"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("got %v, want ErrNotFound", err)
		}
	})

	t.Run("dropped pending table fails the read", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedFaultInjectionAccount(t, store, "account-cancel-read")
		session := seedLiveSession(t, store, account.ID)
		dropTable(t, dbPath, "pending_password_resets")
		err := store.CancelPendingPasswordReset(ctx, account.ID, session, account.PasswordHash, "new")
		requireErrorContaining(t, err, "read pending password reset")
	})

	t.Run("failing posture read", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHeldReset(t, store, "account-cancel-posture")
		session := seedLiveSession(t, store, account.ID)
		dropAccountsSecretColumn(t, dbPath)
		err := store.CancelPendingPasswordReset(ctx, account.ID, session, account.PasswordHash, "new")
		requireErrorContaining(t, err, "read account posture")
	})

	t.Run("a refused accounts update keeps the hold", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHeldReset(t, store, "account-cancel-rotate")
		session := seedLiveSession(t, store, account.ID)
		failAccountsUpdates(t, dbPath)
		err := store.CancelPendingPasswordReset(ctx, account.ID, session, account.PasswordHash, "new")
		requireErrorContaining(t, err, "rotate recovery code on cancel")
		if _, err := store.FindPendingPasswordReset(ctx, account.ID); err != nil {
			t.Fatalf("a failed cancel must keep the hold: %v", err)
		}
	})

	for _, table := range []string{"totp_challenges", "sessions", "password_reset_tokens"} {
		t.Run("a refused delete on "+table, func(t *testing.T) {
			store, dbPath := newFileBackedTestStore(t)
			account := seedHeldReset(t, store, "account-cancel-"+table)
			session := seedLiveSession(t, store, account.ID)
			// The refusing trigger fires only when a row would be deleted.
			execRawSQL(t, dbPath, `INSERT INTO totp_challenges (challenge_id_hash, account_id, created_at, expires_at) VALUES ('c1', '`+account.ID+`','2030-01-01T00:00:00Z', '2030-01-02T00:00:00Z')`)
			execRawSQL(t, dbPath, `INSERT INTO password_reset_tokens (account_id, token_hash, created_at, expires_at) VALUES ('`+account.ID+`', 'th', '2030-01-01T00:00:00Z', '2030-01-02T00:00:00Z')`)
			failDeletesOn(t, dbPath, table)
			err := store.CancelPendingPasswordReset(ctx, account.ID, session, account.PasswordHash, "new")
			requireErrorContaining(t, err, "delete "+table+" on cancel")
		})
	}

	t.Run("a refused delete of the hold", func(t *testing.T) {
		store, dbPath := newFileBackedTestStore(t)
		account := seedHeldReset(t, store, "account-cancel-hold")
		session := seedLiveSession(t, store, account.ID)
		failDeletesOn(t, dbPath, "pending_password_resets")
		err := store.CancelPendingPasswordReset(ctx, account.ID, session, account.PasswordHash, "new")
		requireErrorContaining(t, err, "delete pending password reset")
	})
}
