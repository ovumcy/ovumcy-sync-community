package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// staleSnapshotFixture enrolls under the default test key, then returns a
// service holding a new current key with the enrollment key as previous, on a
// clock two steps past the enrollment (so the previous step is unclaimed).
func staleSnapshotFixture(t *testing.T) (rotated *TOTPService, auth *AuthService, accountID, token string, secret []byte, later time.Time, currentKey []byte) {
	t.Helper()
	auth, original, now := fixedTOTPClock(t)
	accountID, token, secret, _ = enrollTOTP(t, auth, original, now)
	currentKey = totpTestKey(101)
	rotated = NewTOTPService(auth.store, auth, currentKey, "ovumcy-sync-community-test")
	rotated.SetPreviousSecretKeys([][]byte{totpTestKey(1)})
	auth.AttachTOTPChallengeIssuer(rotated)
	later = now.Add(2 * security.TOTPStepSeconds * time.Second)
	setTOTPClock(auth, rotated, later)
	return rotated, auth, accountID, token, secret, later, currentKey
}

// Two requests read the ciphertext under a previous key; the first verifies
// and re-encrypts it, and the second's valid fresh code must still verify
// instead of losing its claim to the rewrite.
func TestVerifyFromAStaleSnapshotSurvivesAConcurrentReencryption(t *testing.T) {
	rotated, auth, accountID, _, secret, later, currentKey := staleSnapshotFixture(t)
	ctx := context.Background()
	stale, err := auth.store.FindAccountByID(ctx, accountID)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}
	step := later.Unix() / security.TOTPStepSeconds

	if err := rotated.VerifyAccountCode(ctx, stale, security.GenerateTOTPCode(secret, step-1)); err != nil {
		t.Fatalf("first verify (previous step): %v", err)
	}
	if got := storedTOTPCiphertext(t, auth, accountID); got == stale.TOTPSecretEncrypted {
		t.Fatal("fixture: the first verify did not re-encrypt")
	}
	if err := rotated.VerifyAccountCode(ctx, stale, security.GenerateTOTPCode(secret, step)); err != nil {
		t.Fatalf("second verify from the stale snapshot: %v", err)
	}
	// The second claim landed: its step is spent, and the secret is still
	// readable under the current key alone.
	if err := rotated.VerifyAccountCode(ctx, stale, security.GenerateTOTPCode(secret, step)); !errors.Is(err, ErrTOTPReplayed) {
		t.Fatalf("replay of the claimed step: got %v, want ErrTOTPReplayed", err)
	}
	if _, err := security.DecryptField(storedTOTPCiphertext(t, auth, accountID), currentKey, aadForTOTPSecret(accountID)); err != nil {
		t.Fatalf("stored value does not open under the current key: %v", err)
	}
}

// A rewrite that changed the secret (a re-enrollment) is no excuse to retry:
// the lost claim stays a replay.
func TestVerifyFromAStaleSnapshotStillLosesToADifferentSecret(t *testing.T) {
	rotated, auth, accountID, _, secret, later, currentKey := staleSnapshotFixture(t)
	ctx := context.Background()
	stale, err := auth.store.FindAccountByID(ctx, accountID)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}
	other, err := security.EncryptField("a-different-secret", currentKey, aadForTOTPSecret(accountID))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if err := auth.store.UpdateTOTPSecretAndEnabled(ctx, accountID, other, true); err != nil {
		t.Fatalf("re-enroll: %v", err)
	}
	code := security.GenerateTOTPCode(secret, later.Unix()/security.TOTPStepSeconds)
	if err := rotated.VerifyAccountCode(ctx, stale, code); !errors.Is(err, ErrTOTPReplayed) {
		t.Fatalf("got %v, want ErrTOTPReplayed", err)
	}
}

// The login challenge reads its own snapshot of the account, then a concurrent
// request re-encrypts: the claim must follow the rewrite.
func TestVerifyChallengeSurvivesAConcurrentReencryption(t *testing.T) {
	rotated, auth, accountID, _, secret, later, currentKey := staleSnapshotFixture(t)
	ctx := context.Background()
	challengeID, _, err := rotated.IssueChallenge(ctx, accountID)
	if err != nil {
		t.Fatalf("IssueChallenge: %v", err)
	}
	step := later.Unix() / security.TOTPStepSeconds
	rewrote := false
	rotated.now = func() time.Time {
		if !rewrote {
			rewrote = true
			stale, err := auth.store.FindAccountByID(ctx, accountID)
			if err != nil {
				t.Fatalf("find account: %v", err)
			}
			rotated.reencryptSecret(ctx, accountID, stale.TOTPSecretEncrypted, string(secret))
		}
		return later
	}
	if _, err := rotated.VerifyChallenge(ctx, challengeID, security.GenerateTOTPCode(secret, step)); err != nil {
		t.Fatalf("VerifyChallenge across a rewrite: %v", err)
	}
	if _, err := security.DecryptField(storedTOTPCiphertext(t, auth, accountID), currentKey, aadForTOTPSecret(accountID)); err != nil {
		t.Fatalf("stored value does not open under the current key: %v", err)
	}
}

// Disable reads the account (ciphertext X), a concurrent request re-encrypts
// X to Y, and Disable's claim and its DisableTOTP guard both hold X: the claim
// follows the rewrite, and the write retries against Y instead of answering an
// invalid code.
func TestDisableSurvivesAConcurrentReencryption(t *testing.T) {
	const password = "correct horse battery staple"
	rotated, auth, accountID, token, secret, later, _ := staleSnapshotFixture(t)
	ctx := context.Background()
	rewrote := false
	rotated.now = func() time.Time {
		if !rewrote {
			rewrote = true
			stale, err := auth.store.FindAccountByID(ctx, accountID)
			if err != nil {
				t.Fatalf("find account: %v", err)
			}
			rotated.reencryptSecret(ctx, accountID, stale.TOTPSecretEncrypted, string(secret))
			if storedTOTPCiphertext(t, auth, accountID) == stale.TOTPSecretEncrypted {
				t.Fatal("fixture: the concurrent request did not re-encrypt")
			}
		}
		return later
	}
	code := security.GenerateTOTPCode(secret, later.Unix()/security.TOTPStepSeconds)
	if err := rotated.Disable(ctx, accountID, StepUp{SessionTokenHash: security.HashToken(token), CurrentPassword: password, TOTPCode: code}); err != nil {
		t.Fatalf("Disable across a rewrite: %v", err)
	}
	account, err := auth.store.FindAccountByID(ctx, accountID)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}
	if account.TOTPEnabled || account.TOTPSecretEncrypted != "" {
		t.Fatal("expected TOTP cleared")
	}
}
