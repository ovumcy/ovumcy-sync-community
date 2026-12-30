package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// seedHeldReset enrolls TOTP on a seeded account and stores a held reset
// bound to its current posture.
func seedHeldReset(t *testing.T, store *Store, accountID string) models.Account {
	t.Helper()
	ctx := context.Background()
	account := seedFaultInjectionAccount(t, store, accountID)
	if _, err := store.db.ExecContext(ctx, `UPDATE accounts SET totp_enabled = 1 WHERE id = ?`, accountID); err != nil {
		t.Fatalf("enable totp: %v", err)
	}
	digest, _, err := readAccountPosture(ctx, store.db, accountID)
	if err != nil {
		t.Fatalf("posture: %v", err)
	}
	now := time.Now().UTC()
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO pending_password_resets (account_id, new_password_hash, new_recovery_code_hash, posture_digest, requested_at, effective_at) VALUES (?, ?, ?, ?, ?, ?)`,
		accountID, "held-password-hash", "held-recovery-hash", digest,
		now.Format(time.RFC3339Nano), now.Add(48*time.Hour).Format(time.RFC3339Nano),
	); err != nil {
		t.Fatalf("seed held reset: %v", err)
	}
	return account
}

// A bcrypt cost upgrade of the same password is not a credential change: the
// held reset still stands after it.
func TestPasswordHashUpgradeKeepsAHeldReset(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	account := seedHeldReset(t, store, "account-held")

	if _, err := store.FindPendingPasswordReset(ctx, account.ID); err != nil {
		t.Fatalf("held reset before the upgrade: %v", err)
	}
	if err := store.UpgradeAccountPasswordHash(ctx, account.ID, account.PasswordHash, "upgraded-hash"); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if _, err := store.FindPendingPasswordReset(ctx, account.ID); err != nil {
		t.Fatalf("the upgrade must not void the held reset: %v", err)
	}

	// A real credential change still voids it.
	if _, err := store.db.ExecContext(ctx, `UPDATE accounts SET recovery_code_hash = 'rotated' WHERE id = ?`, account.ID); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := store.FindPendingPasswordReset(ctx, account.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a rotation must void the held reset, got %v", err)
	}
}

// Cancelling a hold the account has moved past clears it, but answers
// ErrNotFound and rotates nothing, so no recovery code is handed out that the
// account does not hold.
func TestCancelOfAVoidHoldRotatesNothing(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	account := seedHeldReset(t, store, "account-void")
	now := time.Now().UTC()
	if _, err := store.CreateSession(ctx, models.Session{
		ID: "session-void", AccountID: account.ID, TokenHash: "session-void-hash",
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("session: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE pending_password_resets SET posture_digest = 'moved' WHERE account_id = ?`, account.ID); err != nil {
		t.Fatalf("void: %v", err)
	}

	if err := store.CancelPendingPasswordReset(ctx, account.ID, "session-void-hash", account.PasswordHash, "new-recovery-hash"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cancel of a void hold: got %v, want ErrNotFound", err)
	}
	after, err := store.FindAccountByID(ctx, account.ID)
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if after.RecoveryCodeHash != account.RecoveryCodeHash {
		t.Fatal("a void hold's cancel must not rotate the recovery code")
	}
	var left int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pending_password_resets WHERE account_id = ?`, account.ID).Scan(&left); err != nil || left != 0 {
		t.Fatalf("the void hold must be cleared: %d rows, err=%v", left, err)
	}
}

// A held reset is the owner's activity: it moves last_active_at, so the
// inactive-account sweep cannot erase the account while the hold runs.
func TestHoldPasswordResetRecordsAccountActivity(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	account := seedFaultInjectionAccount(t, store, "account-hold-activity")
	if _, err := store.db.ExecContext(ctx, `UPDATE accounts SET totp_enabled = 1, last_active_at = ? WHERE id = ?`,
		time.Now().UTC().Add(-700*time.Hour).Format(time.RFC3339Nano), account.ID); err != nil {
		t.Fatalf("seed: %v", err)
	}
	now := time.Now().UTC()
	if err := store.UpsertPasswordResetToken(ctx, models.PasswordResetToken{
		AccountID: account.ID, TokenHash: "tok-activity", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}, account.RecoveryCodeHash); err != nil {
		t.Fatalf("reset token: %v", err)
	}

	if err := store.HoldPasswordReset(ctx, "tok-activity", now, account.ID, "p", "r", now.Add(48*time.Hour)); err != nil {
		t.Fatalf("hold: %v", err)
	}
	var lastActive string
	if err := store.db.QueryRowContext(ctx, `SELECT last_active_at FROM accounts WHERE id = ?`, account.ID).Scan(&lastActive); err != nil {
		t.Fatalf("read: %v", err)
	}
	if lastActive != now.Format(time.RFC3339Nano) {
		t.Fatalf("last_active_at = %s, want the hold instant %s", lastActive, now.Format(time.RFC3339Nano))
	}
}

// A TOTP secret re-wrapped under the current field key is the same second
// factor: the held reset follows the new ciphertext instead of going void.
func TestHeldResetSurvivesTOTPSecretRewrap(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	account := seedHoldCandidate(t, store, "account-hold-rewrap", "tok-rewrap", now)
	if _, err := store.db.ExecContext(ctx, `UPDATE accounts SET totp_secret_encrypted = 'old-wrap' WHERE id = ?`, account.ID); err != nil {
		t.Fatalf("seed ciphertext: %v", err)
	}
	if err := store.HoldPasswordReset(ctx, "tok-rewrap", now, account.ID, "p", "r", now.Add(48*time.Hour)); err != nil {
		t.Fatalf("hold: %v", err)
	}

	replaced, err := store.ReplaceTOTPSecretCiphertext(ctx, account.ID, "old-wrap", "new-wrap")
	if err != nil || !replaced {
		t.Fatalf("rewrap: replaced=%v err=%v", replaced, err)
	}
	if _, err := store.FindPendingPasswordReset(ctx, account.ID); err != nil {
		t.Fatalf("held reset after rewrap: %v", err)
	}
	if outcome, err := store.ApplyDuePendingPasswordReset(ctx, account.ID, now.Add(49*time.Hour)); err != nil || outcome != PendingPasswordResetApplied {
		t.Fatalf("apply after rewrap: outcome=%v err=%v", outcome, err)
	}
}

// A ciphertext that moved first replaces nothing and leaves the hold as it is.
func TestTOTPSecretRewrapOnAMovedCiphertextLeavesTheHold(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	account := seedHoldCandidate(t, store, "account-hold-rewrap-moved", "tok-rewrap-moved", now)
	if _, err := store.db.ExecContext(ctx, `UPDATE accounts SET totp_secret_encrypted = 'stored-wrap' WHERE id = ?`, account.ID); err != nil {
		t.Fatalf("seed ciphertext: %v", err)
	}
	if err := store.HoldPasswordReset(ctx, "tok-rewrap-moved", now, account.ID, "p", "r", now.Add(48*time.Hour)); err != nil {
		t.Fatalf("hold: %v", err)
	}
	replaced, err := store.ReplaceTOTPSecretCiphertext(ctx, account.ID, "not-the-stored-wrap", "new-wrap")
	if err != nil || replaced {
		t.Fatalf("rewrap of a moved ciphertext: replaced=%v err=%v", replaced, err)
	}
	if _, err := store.FindPendingPasswordReset(ctx, account.ID); err != nil {
		t.Fatalf("held reset: %v", err)
	}
}
