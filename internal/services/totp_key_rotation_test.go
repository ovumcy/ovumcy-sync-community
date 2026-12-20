package services

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

func totpTestKey(seed byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = seed + byte(i)
	}
	return key
}

// enrolledKeyRotationFixture enrolls an account under the default test key
// (seed 1) and returns a second service over the same store that holds
// currentKey and previous, on the clock one step past the enrollment.
func enrolledKeyRotationFixture(t *testing.T, currentKey []byte, previous [][]byte) (rotated *TOTPService, auth *AuthService, accountID string, secret []byte, later time.Time) {
	t.Helper()
	auth, original, now := fixedTOTPClock(t)
	accountID, _, secret, _ = enrollTOTP(t, auth, original, now)

	rotated = NewTOTPService(auth.store, auth, currentKey, "ovumcy-sync-community-test")
	rotated.SetPreviousSecretKeys(previous)
	auth.AttachTOTPChallengeIssuer(rotated)
	later = now.Add(security.TOTPStepSeconds * time.Second)
	setTOTPClock(auth, rotated, later)
	return rotated, auth, accountID, secret, later
}

func storedTOTPCiphertext(t *testing.T, auth *AuthService, accountID string) string {
	t.Helper()
	account, err := auth.store.FindAccountByID(context.Background(), accountID)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}
	return account.TOTPSecretEncrypted
}

func TestStepUpCodeUnderAPreviousKeyVerifiesAndReencryptsUnderTheCurrentKey(t *testing.T) {
	previousKey := totpTestKey(1)
	currentKey := totpTestKey(101)
	rotated, auth, accountID, secret, later := enrolledKeyRotationFixture(t, currentKey, [][]byte{previousKey})
	ctx := context.Background()

	before := storedTOTPCiphertext(t, auth, accountID)
	if _, err := security.DecryptField(before, currentKey, aadForTOTPSecret(accountID)); err == nil {
		t.Fatal("fixture: the stored value must start under the previous key")
	}
	account, err := auth.store.FindAccountByID(ctx, accountID)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}

	// A wrong code under a previous key leaves the stored value alone.
	if err := rotated.VerifyAccountCode(ctx, account, "000000"); !errors.Is(err, ErrTOTPInvalidCode) {
		t.Fatalf("wrong code: got %v, want ErrTOTPInvalidCode", err)
	}
	if got := storedTOTPCiphertext(t, auth, accountID); got != before {
		t.Fatal("a wrong code must not re-encrypt the stored secret")
	}

	code := security.GenerateTOTPCode(secret, later.Unix()/security.TOTPStepSeconds)
	if err := rotated.VerifyAccountCode(ctx, account, code); err != nil {
		t.Fatalf("verify under a previous key: %v", err)
	}

	after := storedTOTPCiphertext(t, auth, accountID)
	if after == before {
		t.Fatal("the stored secret was not re-encrypted")
	}
	plain, err := security.DecryptField(after, currentKey, aadForTOTPSecret(accountID))
	if err != nil || plain != string(secret) {
		t.Fatalf("re-encrypted value does not open under the current key to the same secret: %v", err)
	}
	if _, err := security.DecryptField(after, previousKey, aadForTOTPSecret(accountID)); err == nil {
		t.Fatal("the re-encrypted value must no longer open under the previous key")
	}

	// The claimed step survives the rewrite: the same code is a replay.
	fresh, err := auth.store.FindAccountByID(ctx, accountID)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}
	if err := rotated.VerifyAccountCode(ctx, fresh, code); !errors.Is(err, ErrTOTPReplayed) {
		t.Fatalf("replay after re-encryption: got %v, want ErrTOTPReplayed", err)
	}
	// A service holding only the current key now reads the account.
	currentOnly := NewTOTPService(auth.store, auth, currentKey, "ovumcy-sync-community-test")
	next := later.Add(security.TOTPStepSeconds * time.Second)
	setTOTPClock(auth, currentOnly, next)
	if err := currentOnly.VerifyAccountCode(ctx, fresh, security.GenerateTOTPCode(secret, next.Unix()/security.TOTPStepSeconds)); err != nil {
		t.Fatalf("current-key-only verify after rotation: %v", err)
	}
}

func TestLoginChallengeUnderAPreviousKeyReencryptsUnderTheCurrentKey(t *testing.T) {
	previousKey := totpTestKey(1)
	currentKey := totpTestKey(101)
	rotated, auth, accountID, secret, later := enrolledKeyRotationFixture(t, currentKey, [][]byte{previousKey})
	ctx := context.Background()
	before := storedTOTPCiphertext(t, auth, accountID)

	challengeID, _, err := rotated.IssueChallenge(ctx, accountID)
	if err != nil {
		t.Fatalf("IssueChallenge: %v", err)
	}
	if _, err := rotated.VerifyChallenge(ctx, challengeID, security.GenerateTOTPCode(secret, later.Unix()/security.TOTPStepSeconds)); err != nil {
		t.Fatalf("VerifyChallenge under a previous key: %v", err)
	}

	after := storedTOTPCiphertext(t, auth, accountID)
	if after == before {
		t.Fatal("the stored secret was not re-encrypted at the login challenge")
	}
	if _, err := security.DecryptField(after, currentKey, aadForTOTPSecret(accountID)); err != nil {
		t.Fatalf("re-encrypted value does not open under the current key: %v", err)
	}
}

// With no key that opens the stored value the verify fails closed, whichever
// previous keys are configured, and nothing is rewritten.
func TestStepUpCodeWithNoMatchingKeyFailsClosed(t *testing.T) {
	cases := map[string][][]byte{
		"no previous keys":        nil,
		"unrelated previous keys": {totpTestKey(51), totpTestKey(151)},
	}
	for name, previous := range cases {
		t.Run(name, func(t *testing.T) {
			rotated, auth, accountID, secret, later := enrolledKeyRotationFixture(t, totpTestKey(101), previous)
			ctx := context.Background()
			before := storedTOTPCiphertext(t, auth, accountID)
			account, err := auth.store.FindAccountByID(ctx, accountID)
			if err != nil {
				t.Fatalf("find account: %v", err)
			}

			code := security.GenerateTOTPCode(secret, later.Unix()/security.TOTPStepSeconds)
			if err := rotated.VerifyAccountCode(ctx, account, code); !errors.Is(err, ErrTOTPSecretDecrypt) {
				t.Fatalf("got %v, want ErrTOTPSecretDecrypt", err)
			}
			challengeID, _, err := rotated.IssueChallenge(ctx, accountID)
			if err != nil {
				t.Fatalf("IssueChallenge: %v", err)
			}
			if _, err := rotated.VerifyChallenge(ctx, challengeID, code); !errors.Is(err, ErrTOTPSecretDecrypt) {
				t.Fatalf("challenge: got %v, want ErrTOTPSecretDecrypt", err)
			}
			if got := storedTOTPCiphertext(t, auth, accountID); got != before {
				t.Fatal("a failed decrypt must not rewrite the stored secret")
			}
		})
	}
}

// A value another account's row carries never opens under any key: the
// account id is part of the bound data under the previous keys too.
func TestPreviousKeyDecryptStaysBoundToTheAccount(t *testing.T) {
	previousKey := totpTestKey(1)
	rotated, auth, accountID, _, _ := enrolledKeyRotationFixture(t, totpTestKey(101), [][]byte{previousKey})
	stored := storedTOTPCiphertext(t, auth, accountID)
	if _, _, err := rotated.decryptSecret(stored, "another-account-id"); err == nil {
		t.Fatal("a ciphertext must not open under another account's bound data")
	}
	if _, underPrevious, err := rotated.decryptSecret(stored, accountID); err != nil || !underPrevious {
		t.Fatalf("own account: underPrevious=%v err=%v", underPrevious, err)
	}
}

func TestReplaceTOTPSecretCiphertextIsGuardedOnTheOldValue(t *testing.T) {
	_, auth, accountID, _, _ := enrolledKeyRotationFixture(t, totpTestKey(101), nil)
	ctx := context.Background()
	stored := storedTOTPCiphertext(t, auth, accountID)

	if ok, err := auth.store.ReplaceTOTPSecretCiphertext(ctx, accountID, "not-the-stored-value", "x"); err != nil || ok {
		t.Fatalf("stale old value: ok=%v err=%v, want false/nil", ok, err)
	}
	if ok, err := auth.store.ReplaceTOTPSecretCiphertext(ctx, "unknown-account", stored, "x"); err != nil || ok {
		t.Fatalf("unknown account: ok=%v err=%v, want false/nil", ok, err)
	}
	if got := storedTOTPCiphertext(t, auth, accountID); got != stored {
		t.Fatal("a refused replace changed the stored value")
	}
	if ok, err := auth.store.ReplaceTOTPSecretCiphertext(ctx, accountID, stored, "replaced"); err != nil || !ok {
		t.Fatalf("matching old value: ok=%v err=%v, want true/nil", ok, err)
	}
}

// Step -1 verifies once (a replay is refused), step -2 never verifies.
func TestStepUpAcceptsThePreviousStepOnceAndRefusesTwoStepsBack(t *testing.T) {
	auth, totp, now := fixedTOTPClock(t)
	accountID, _, secret, _ := enrollTOTP(t, auth, totp, now)
	ctx := context.Background()
	account, err := auth.store.FindAccountByID(ctx, accountID)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}

	// Two steps after enrollment: the enrollment step is two back.
	at := now.Add(2 * security.TOTPStepSeconds * time.Second)
	setTOTPClock(auth, totp, at)
	step := at.Unix() / security.TOTPStepSeconds

	twoBack := security.GenerateTOTPCode(secret, step-2)
	if err := totp.VerifyAccountCode(ctx, account, twoBack); !errors.Is(err, ErrTOTPInvalidCode) {
		t.Fatalf("two steps back: got %v, want ErrTOTPInvalidCode (not a replay: it never verified)", err)
	}
	// One step ahead of the server's clock is refused too.
	if err := totp.VerifyAccountCode(ctx, account, security.GenerateTOTPCode(secret, step+1)); !errors.Is(err, ErrTOTPInvalidCode) {
		t.Fatalf("one step ahead: got %v, want ErrTOTPInvalidCode", err)
	}

	previous := security.GenerateTOTPCode(secret, step-1)
	if err := totp.VerifyAccountCode(ctx, account, previous); err != nil {
		t.Fatalf("previous step: %v", err)
	}
	if err := totp.VerifyAccountCode(ctx, account, previous); !errors.Is(err, ErrTOTPReplayed) {
		t.Fatalf("previous step replayed: got %v, want ErrTOTPReplayed", err)
	}
	// The current step's code is higher than the claimed one and still verifies.
	if err := totp.VerifyAccountCode(ctx, account, security.GenerateTOTPCode(secret, step)); err != nil {
		t.Fatalf("current step after claiming the previous one: %v", err)
	}
}

type previousKeyMetrics struct{ results []string }

func (m *previousKeyMetrics) ObserveTOTPEnrollmentCompletion(string) {}
func (m *previousKeyMetrics) ObserveTOTPChallengeCompletion(string)  {}
func (m *previousKeyMetrics) ObserveTOTPPreviousKey(result string) {
	m.results = append(m.results, result)
}

// Disable's write is guarded on the ciphertext it verified against, so a
// secret under a previous key must not be re-encrypted before that write.
func TestDisableUnderAPreviousKeyClearsTheSecret(t *testing.T) {
	auth, original, now := fixedTOTPClock(t)
	accountID, sessionToken, secret, _ := enrollTOTP(t, auth, original, now)
	rotated := NewTOTPService(auth.store, auth, totpTestKey(101), "ovumcy-sync-community-test")
	rotated.SetPreviousSecretKeys([][]byte{totpTestKey(1)})
	observed := &previousKeyMetrics{}
	rotated.AttachMetricsObserver(observed)
	later := now.Add(security.TOTPStepSeconds * time.Second)
	setTOTPClock(auth, rotated, later)

	code := security.GenerateTOTPCode(secret, later.Unix()/security.TOTPStepSeconds)
	stepUp := StepUp{SessionTokenHash: security.HashToken(sessionToken), CurrentPassword: "correct horse battery staple", TOTPCode: code}
	if err := rotated.Disable(context.Background(), accountID, stepUp); err != nil {
		t.Fatalf("disable under a previous key: %v", err)
	}
	if got := storedTOTPCiphertext(t, auth, accountID); got != "" {
		t.Fatal("disable left a stored secret behind")
	}
	if got := strings.Join(observed.results, ","); got != "read" {
		t.Fatalf("previous-key metric = %q, want read", got)
	}
}

func TestPreviousKeyMetricCountsReadAndReencryption(t *testing.T) {
	rotated, auth, accountID, secret, later := enrolledKeyRotationFixture(t, totpTestKey(101), [][]byte{totpTestKey(1)})
	observed := &previousKeyMetrics{}
	rotated.AttachMetricsObserver(observed)
	ctx := context.Background()
	account, err := auth.store.FindAccountByID(ctx, accountID)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}
	if err := rotated.VerifyAccountCode(ctx, account, security.GenerateTOTPCode(secret, later.Unix()/security.TOTPStepSeconds)); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got := strings.Join(observed.results, ","); got != "read,reencrypted" {
		t.Fatalf("previous-key metric = %q, want read,reencrypted", got)
	}

	// The rewrite is guarded on the ciphertext read: a stale one reports the
	// failure instead of overwriting.
	observed.results = nil
	rotated.reencryptSecret(ctx, accountID, "stale-ciphertext", string(secret))
	if got := strings.Join(observed.results, ","); got != "reencrypt_failed" {
		t.Fatalf("previous-key metric = %q, want reencrypt_failed", got)
	}
}
