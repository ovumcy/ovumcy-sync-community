package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

const lowFindingsPassword = "correct horse battery staple"

// An in-session step-up success forgives only the owner's client bucket: the
// account bucket pools every client's failures, so a stolen session plus the
// password cannot buy five fresh guesses by waiting for the owner's step-up.
func TestInSessionTOTPSuccessKeepsOtherClientsFailuresInTheAccountBucket(t *testing.T) {
	auth, totp, now := fixedTOTPClock(t)
	accountID, _, secret, _ := enrollTOTP(t, auth, totp, now)
	ctx := context.Background()

	start := now.Add(security.TOTPStepSeconds * time.Second)
	setTOTPClock(auth, totp, start)
	account, err := totp.store.FindAccountByID(ctx, accountID)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}
	wrong := wrongTOTPCode(t, secret, start)
	for i := range maxTOTPAttempts - 1 {
		err := totp.VerifyAccountCode(fromClient(fmt.Sprintf("203.0.113.%d", i+1)), account, wrong)
		if !errors.Is(err, ErrTOTPInvalidCode) {
			t.Fatalf("guess %d: expected ErrTOTPInvalidCode, got %v", i+1, err)
		}
	}

	valid := security.GenerateTOTPCode(secret, start.UTC().Unix()/security.TOTPStepSeconds)
	if err := totp.VerifyAccountCode(fromClient("198.51.100.1"), account, valid); err != nil {
		t.Fatalf("the owner's step-up: %v", err)
	}

	if err := totp.VerifyAccountCode(fromClient("203.0.113.100"), account, wrong); !errors.Is(err, ErrTOTPInvalidCode) {
		t.Fatalf("the one guess left in the pooled budget: expected ErrTOTPInvalidCode, got %v", err)
	}
	if err := totp.VerifyAccountCode(fromClient("203.0.113.101"), account, wrong); !errors.Is(err, ErrTOTPLocked) {
		t.Fatalf("the owner's success reset the pooled account bucket: got %v", err)
	}
}

// The owner's own successes never spend the budget: the success refunds its
// slot and clears its client bucket, so any number of step-ups stay possible.
func TestInSessionTOTPSuccessesDoNotSpendTheBudget(t *testing.T) {
	auth, totp, now := fixedTOTPClock(t)
	accountID, _, secret, _ := enrollTOTP(t, auth, totp, now)
	ctx := fromClient("198.51.100.1")
	account, err := totp.store.FindAccountByID(ctx, accountID)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}
	at := now
	for i := range maxTOTPAttempts + 3 {
		at = at.Add(security.TOTPStepSeconds * time.Second)
		setTOTPClock(auth, totp, at)
		code := security.GenerateTOTPCode(secret, at.UTC().Unix()/security.TOTPStepSeconds)
		if err := totp.VerifyAccountCode(ctx, account, code); err != nil {
			t.Fatalf("step-up %d: %v", i+1, err)
		}
	}
}

// failTOTPClaims makes every claim of a TOTP step fail in the store, while the
// reads around it keep working.
func failTOTPClaims(t *testing.T, dbPath string) {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := raw.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
		t.Fatalf("configure raw sqlite: %v", err)
	}
	if _, err := raw.Exec(`CREATE TRIGGER fail_totp_claim BEFORE UPDATE OF totp_last_used_step ON accounts
		BEGIN SELECT RAISE(ABORT, 'claim fault'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
}

func allowTOTPClaims(t *testing.T, dbPath string) {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := raw.Exec(`DROP TRIGGER fail_totp_claim`); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
}

func bucketCount(totp *TOTPService, key string) int {
	totp.attempts.mu.Lock()
	defer totp.attempts.mu.Unlock()
	return totp.attempts.entries[key].count
}

func lifetimeCount(t *testing.T, dbPath, accountID string) int {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = raw.Close() }()
	var count int
	err = raw.QueryRow(`SELECT failed_attempts FROM totp_failure_windows WHERE account_id = ?`, accountID).Scan(&count)
	if errors.Is(err, sql.ErrNoRows) {
		return 0
	}
	if err != nil {
		t.Fatalf("read lifetime count: %v", err)
	}
	return count
}

// A correct enrollment code whose claim the store fails is not a spent guess:
// neither the rolling slot nor the pending secret's lifetime slot stays
// charged, and the same code works once the store recovers.
func TestCompleteEnrollmentStoreFaultSpendsNoGuess(t *testing.T) {
	auth, totp, dbPath, now := newFileBackedTOTPServices(t)
	ctx := context.Background()
	registered, err := auth.Register(ctx, "owner@example.com", lowFindingsPassword)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	sessionHash := security.HashToken(registered.SessionToken)
	start, err := totp.StartEnrollment(ctx, registered.AccountID, StepUp{SessionTokenHash: sessionHash, CurrentPassword: lowFindingsPassword})
	if err != nil {
		t.Fatalf("StartEnrollment: %v", err)
	}
	secret, err := security.DecodeTOTPSecretBase32(start.SecretBase32)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	code := security.GenerateTOTPCode(secret, now.UTC().Unix()/security.TOTPStepSeconds)

	failTOTPClaims(t, dbPath)
	_, err = totp.CompleteEnrollment(ctx, registered.AccountID, sessionHash, code)
	if err == nil || errors.Is(err, ErrTOTPInvalidCode) || !strings.Contains(err.Error(), "claim fault") {
		t.Fatalf("expected the claim store fault to surface, got %v", err)
	}
	budget := totp.budget(ctx, totpPurposeEnroll, registered.AccountID)
	if got := bucketCount(totp, budget.client); got != 0 {
		t.Fatalf("client bucket holds %d after a store fault, want 0", got)
	}
	if got := bucketCount(totp, budget.account); got != 0 {
		t.Fatalf("account bucket holds %d after a store fault, want 0", got)
	}
	if got := lifetimeCount(t, dbPath, registered.AccountID); got != 0 {
		t.Fatalf("lifetime count = %d after a store fault, want 0", got)
	}

	allowTOTPClaims(t, dbPath)
	if _, err := totp.CompleteEnrollment(ctx, registered.AccountID, sessionHash, code); err != nil {
		t.Fatalf("the same code after the store recovered: %v", err)
	}
}

func TestVerifyChallengeStoreFaultSpendsNoGuess(t *testing.T) {
	auth, totp, dbPath, now := newFileBackedTOTPServices(t)
	ctx := context.Background()
	accountID, challengeID, secret := enrollAndChallengeTOTP(t, auth, totp, now)

	at := now.Add(security.TOTPStepSeconds * time.Second)
	setTOTPClock(auth, totp, at)
	code := security.GenerateTOTPCode(secret, at.UTC().Unix()/security.TOTPStepSeconds)

	failTOTPClaims(t, dbPath)
	_, err := totp.VerifyChallenge(ctx, challengeID, code)
	if err == nil || errors.Is(err, ErrTOTPInvalidCode) || !strings.Contains(err.Error(), "claim fault") {
		t.Fatalf("expected the claim store fault to surface, got %v", err)
	}
	budget := totp.budget(ctx, totpPurposeSignIn, accountID)
	if got := bucketCount(totp, budget.account); got != 0 {
		t.Fatalf("account bucket holds %d after a store fault, want 0", got)
	}
	if got := bucketCount(totp, budget.client); got != 0 {
		t.Fatalf("client bucket holds %d after a store fault, want 0", got)
	}
}

func TestVerifyAccountCodeStoreFaultSpendsNoGuess(t *testing.T) {
	auth, totp, dbPath, now := newFileBackedTOTPServices(t)
	ctx := context.Background()
	accountID, _, secret, _ := enrollTOTP(t, auth, totp, now)
	account, err := totp.store.FindAccountByID(ctx, accountID)
	if err != nil {
		t.Fatalf("find account: %v", err)
	}

	at := now.Add(security.TOTPStepSeconds * time.Second)
	setTOTPClock(auth, totp, at)
	code := security.GenerateTOTPCode(secret, at.UTC().Unix()/security.TOTPStepSeconds)

	failTOTPClaims(t, dbPath)
	err = totp.VerifyAccountCode(ctx, account, code)
	if err == nil || errors.Is(err, ErrTOTPInvalidCode) || !strings.Contains(err.Error(), "claim fault") {
		t.Fatalf("expected the claim store fault to surface, got %v", err)
	}
	budget := totp.budget(ctx, totpPurposeStepUp, accountID)
	if got := bucketCount(totp, budget.account); got != 0 {
		t.Fatalf("account bucket holds %d after a store fault, want 0", got)
	}
	if got := bucketCount(totp, budget.client); got != 0 {
		t.Fatalf("client bucket holds %d after a store fault, want 0", got)
	}
}

// A challenge that spent its wrong-code ceiling stays refused even when the
// best-effort burn did not delete it: the correct code mints no session.
func TestVerifyChallengeRefusesAnExhaustedChallengeThatWasNotBurnt(t *testing.T) {
	auth, totp, dbPath, now := newFileBackedTOTPServices(t)
	accountID, challengeID, secret := enrollAndChallengeTOTP(t, auth, totp, now)
	ctx := context.Background()

	for range maxTOTPChallengeFailedAttempts {
		if _, err := totp.store.IncrementTOTPChallengeFailedAttempts(ctx, security.HashToken(challengeID)); err != nil {
			t.Fatalf("increment: %v", err)
		}
	}

	at := now.Add(security.TOTPStepSeconds * time.Second)
	setTOTPClock(auth, totp, at)
	code := security.GenerateTOTPCode(secret, at.UTC().Unix()/security.TOTPStepSeconds)
	if _, err := totp.VerifyChallenge(ctx, challengeID, code); !errors.Is(err, ErrTOTPChallengeInvalid) {
		t.Fatalf("expected ErrTOTPChallengeInvalid for an exhausted challenge, got %v", err)
	}
	if n := countSessions(t, dbPath, accountID); n != 1 {
		t.Fatalf("an exhausted challenge minted a session: %d sessions (the registration one expected)", n)
	}
	// Refused before the sign-in budget, and the dead row pruned.
	budget := totp.budget(ctx, totpPurposeSignIn, accountID)
	if got := bucketCount(totp, budget.account) + bucketCount(totp, budget.client); got != 0 {
		t.Fatalf("an exhausted challenge charged the sign-in budget: %d", got)
	}
	if _, err := totp.store.FindTOTPChallengeByHash(ctx, security.HashToken(challengeID)); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("expected the exhausted challenge pruned, got %v", err)
	}
}

// A new enrollment starts with a fresh lifetime count, stored with the secret.
func TestStartEnrollmentDoesNotInheritAnExhaustedLifetimeCount(t *testing.T) {
	auth, totp, dbPath, now := newFileBackedTOTPServices(t)
	ctx := context.Background()
	registered, err := auth.Register(ctx, "owner@example.com", lowFindingsPassword)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	stepUp := StepUp{SessionTokenHash: security.HashToken(registered.SessionToken), CurrentPassword: lowFindingsPassword}
	if _, err := totp.StartEnrollment(ctx, registered.AccountID, stepUp); err != nil {
		t.Fatalf("first StartEnrollment: %v", err)
	}
	for range maxPendingEnrollmentAttempts + 1 {
		if _, err := totp.store.ReservePendingEnrollmentTOTPAttempt(ctx, registered.AccountID, now, maxPendingEnrollmentAttempts); err != nil {
			t.Fatalf("spend lifetime count: %v", err)
		}
	}
	if got := lifetimeCount(t, dbPath, registered.AccountID); got <= maxPendingEnrollmentAttempts {
		t.Fatalf("setup: lifetime count = %d, want it past the cap", got)
	}

	if _, err := totp.StartEnrollment(ctx, registered.AccountID, stepUp); err != nil {
		t.Fatalf("second StartEnrollment: %v", err)
	}
	if got := lifetimeCount(t, dbPath, registered.AccountID); got != 0 {
		t.Fatalf("a new enrollment inherited a lifetime count of %d", got)
	}
}

func countSessions(t *testing.T, dbPath, accountID string) int {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = raw.Close() }()
	var n int
	row := raw.QueryRow(`SELECT COUNT(*) FROM sessions WHERE account_id = ?`, accountID)
	if err := row.Scan(&n); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	return n
}
