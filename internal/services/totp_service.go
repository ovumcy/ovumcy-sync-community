package services

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

var (
	ErrTOTPNotConfigured = errors.New("totp_not_configured")
	// ErrTOTPNotEnabled and ErrTOTPEnrollmentNotStarted are account states,
	// distinct from ErrTOTPNotConfigured (no FIELD_ENCRYPTION_KEY).
	ErrTOTPNotEnabled           = errors.New("totp_not_enabled")
	ErrTOTPEnrollmentNotStarted = errors.New("totp_enrollment_not_started")
	// ErrTOTPEnrollmentDiscarded: the pending secret's lifetime verify budget
	// is spent and the secret discarded; only a new enrollment start helps.
	ErrTOTPEnrollmentDiscarded = errors.New("totp_enrollment_discarded")
	ErrTOTPAlreadyEnabled      = errors.New("totp_already_enabled")
	ErrTOTPSecretEncrypt       = errors.New("totp_secret_encrypt")
	ErrTOTPSecretDecrypt       = errors.New("totp_secret_decrypt")
	ErrTOTPInvalidCode         = errors.New("totp_invalid_code")
	ErrTOTPReplayed            = errors.New("totp_replayed")
	ErrTOTPChallengeInvalid    = errors.New("totp_challenge_invalid")
	ErrTOTPLocked              = errors.New("totp_locked")
)

// TOTPLockedError reports a spent TOTP budget and when it opens again.
// errors.Is(err, ErrTOTPLocked) matches it.
type TOTPLockedError struct {
	RetryAfter time.Duration
}

func (e *TOTPLockedError) Error() string { return ErrTOTPLocked.Error() }

func (e *TOTPLockedError) Unwrap() error { return ErrTOTPLocked }

// maxPendingEnrollmentAttempts gives one pending secret a lifetime of guesses
// on top of the rolling enrollment budget: a rolling budget alone would let a
// stolen session pace its guesses and never reach the burn. StartEnrollment
// and a completed enrollment clear it.
const maxPendingEnrollmentAttempts = 10

// TOTPChallengeTTL is how long a login-second-factor challenge remains
// usable. 5 minutes is long enough that an owner has time to open their
// authenticator app and type the code, short enough that a leaked
// challenge ID is bounded.
const TOTPChallengeTTL = 5 * time.Minute

// maxTOTPChallengeFailedAttempts is the per-challenge brute-force ceiling.
// A 6-digit TOTP code has 1e6 possibilities (and 2e6 across the two-step
// window). Allowing 5 guesses keeps a wrong-fingered owner happy while
// making a 5-minute online brute force essentially impossible. Past the
// ceiling the challenge id is burnt and the caller must restart from
// password login.
const maxTOTPChallengeFailedAttempts = 5

// TOTPMetricsObserver is the optional observability hook TOTPService uses to
// report enrollment-verify and login-challenge outcomes. It exists as an
// interface so the service does not import `internal/api` (the package that
// owns the Prometheus registry). Servers running without metrics pass nil
// and the calls are no-ops.
type TOTPMetricsObserver interface {
	ObserveTOTPEnrollmentCompletion(result string)
	ObserveTOTPChallengeCompletion(result string)
	ObserveTOTPPreviousKey(result string)
}

// TOTPService owns enrollment, verification, disable, and the login
// second-factor challenge flow. The encrypted secret is stored on the
// account row; the AEAD key comes from the server config.
type TOTPService struct {
	store     *db.Store
	auth      *AuthService
	secretKey []byte
	// previousKeys are earlier field-encryption keys, read-only (see
	// SetPreviousSecretKeys).
	previousKeys [][]byte
	issuer       string
	now          func() time.Time
	newSecret    func() ([]byte, error)
	metrics      TOTPMetricsObserver
	attempts     *totpAttemptLimiter
}

func NewTOTPService(
	store *db.Store,
	auth *AuthService,
	secretKey []byte,
	issuer string,
) *TOTPService {
	return &TOTPService{
		store:     store,
		auth:      auth,
		secretKey: secretKey,
		issuer:    issuer,
		now:       time.Now,
		newSecret: security.NewTOTPSecret,
		attempts:  newTOTPAttemptLimiter(),
	}
}

// AttachMetricsObserver wires an observability hook for enrollment-verify and
// login-challenge outcomes. nil disables metrics for this service.
func (s *TOTPService) AttachMetricsObserver(observer TOTPMetricsObserver) {
	s.metrics = observer
}

func (s *TOTPService) observeEnrollmentCompletion(result string) {
	if s.metrics != nil {
		s.metrics.ObserveTOTPEnrollmentCompletion(result)
	}
}

func (s *TOTPService) observeChallengeCompletion(result string) {
	if s.metrics != nil {
		s.metrics.ObserveTOTPChallengeCompletion(result)
	}
}

func (s *TOTPService) observePreviousKey(result string) {
	if s.metrics != nil {
		s.metrics.ObserveTOTPPreviousKey(result)
	}
}

// Configured returns false when the server has no field encryption key set,
// in which case all TOTP endpoints must return ErrTOTPNotConfigured rather
// than silently failing to encrypt the secret.
func (s *TOTPService) Configured() bool {
	return len(s.secretKey) > 0
}

// TOTPEnrollmentStart is returned from StartEnrollment. The plaintext secret
// is surfaced for manual entry; the provisioning URI is for QR code rendering.
type TOTPEnrollmentStart struct {
	SecretBase32    string `json:"secret_base32"`
	ProvisioningURI string `json:"provisioning_uri"`
}

// StartEnrollment verifies the current password, generates a fresh TOTP
// secret, encrypts it under the field key bound to the account id, and
// stores it with totp_enabled=false. A subsequent CompleteEnrollment call
// must verify a code from the user's authenticator app before TOTP is
// actually treated as enabled on login.
//
// If TOTP is already enabled the caller must Disable first.
func (s *TOTPService) StartEnrollment(
	ctx context.Context,
	accountID string,
	stepUp StepUp,
) (TOTPEnrollmentStart, error) {
	if !s.Configured() {
		return TOTPEnrollmentStart{}, ErrTOTPNotConfigured
	}

	account, err := s.store.FindAccountByID(ctx, accountID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return TOTPEnrollmentStart{}, ErrUnauthorized
		}
		return TOTPEnrollmentStart{}, err
	}

	if account.TOTPEnabled {
		return TOTPEnrollmentStart{}, ErrTOTPAlreadyEnabled
	}

	if err := compareCurrentPassword(account.PasswordHash, stepUp.CurrentPassword); err != nil {
		return TOTPEnrollmentStart{}, err
	}

	secret, err := s.newSecret()
	if err != nil {
		return TOTPEnrollmentStart{}, err
	}

	encrypted, err := security.EncryptField(string(secret), s.secretKey, aadForTOTPSecret(accountID))
	if err != nil {
		return TOTPEnrollmentStart{}, fmt.Errorf("%w: %v", ErrTOTPSecretEncrypt, err) // codecov:ignore -- s.secretKey is always non-empty (Configured() above already gated on it) and aadForTOTPSecret always returns a non-empty aad, so EncryptField only ever fails on its underlying crypto primitives, which cannot occur in practice (see internal/security/field_crypto.go's own codecov:ignore annotations on that path).
	}

	// Write the fresh pending secret, only while TOTP is still off. This
	// resets totp_last_used_step to 0 on purpose: a leftover high step from a
	// previous secret (a prior enrollment or an abandoned one) would otherwise
	// reject this new secret's first valid code inside the same skew window.
	// The step claim is only meaningful for the secret that earned it, so a
	// new secret starts from a clean step. (The enable in CompleteEnrollment,
	// by contrast, preserves the step — see EnableTOTPAndRotateRecoveryCode.)
	// A caller whose session was revoked while the body was in flight writes
	// nothing (ErrSessionRevoked → 401), and one verified against a password
	// changed meanwhile writes nothing either.
	if err := s.store.StorePendingTOTPSecret(ctx, accountID, account.PasswordHash, stepUp.SessionTokenHash, encrypted); err != nil {
		switch {
		case errors.Is(err, db.ErrSessionRevoked):
			return TOTPEnrollmentStart{}, ErrUnauthorized
		case errors.Is(err, db.ErrPasswordChanged):
			return TOTPEnrollmentStart{}, ErrInvalidCurrentPassword
		// codecov:ignore:start -- the branches below need the account row to
		// change specifically for THIS write, after the FindAccountByID lookup
		// above within this one synchronous call: ErrNotFound and ErrConflict
		// are TOCTOUs (account deleted, or a concurrent verify enabled TOTP,
		// mid-call — same class as the managed_bridge_service.go precedents;
		// the store branches are covered in internal/db/totp_enable_test.go)
		// and the generic case needs a fake driver (same same-table-multi-step
		// limitation as the RowsAffected/COMMIT deviations in
		// internal/db/fault_injection_test.go).
		case errors.Is(err, db.ErrNotFound):
			return TOTPEnrollmentStart{}, ErrUnauthorized
		case errors.Is(err, db.ErrConflict):
			return TOTPEnrollmentStart{}, ErrTOTPAlreadyEnabled
		}
		return TOTPEnrollmentStart{}, err
		// codecov:ignore:end
	}

	// StorePendingTOTPSecret has already cleared the lifetime guess count in
	// the transaction that stored the new secret: a new secret is a fresh
	// guessing space, and the password re-check above is what restarting it
	// costs.
	return TOTPEnrollmentStart{
		SecretBase32: security.EncodeTOTPSecretBase32(secret),
		ProvisioningURI: security.BuildTOTPProvisioningURI(
			secret,
			s.issuer,
			account.Login,
		),
	}, nil
}

// CompleteEnrollment finalises a pending enrollment by verifying the user
// can produce a current TOTP code from the secret stashed by
// StartEnrollment. On success: totp_enabled=true, the matching step is
// claimed so it cannot be reused, the recovery code is rotated (pending reset
// tokens die with the old one), and every other session of the account is
// revoked (enabling 2FA is a security-state change). The new plaintext
// recovery code is returned for the client to show once.
//
// The rotation closes a downgrade: a reset with a recovery code clears TOTP,
// so a code issued before enrollment would otherwise let a password holder
// remove the second factor without ever presenting it.
func (s *TOTPService) CompleteEnrollment(
	ctx context.Context,
	accountID string,
	currentSessionTokenHash string,
	code string,
) (string, error) {
	if !s.Configured() {
		return "", ErrTOTPNotConfigured
	}

	account, err := s.store.FindAccountByID(ctx, accountID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return "", ErrUnauthorized
		}
		return "", err
	}
	if account.TOTPEnabled {
		return "", ErrTOTPAlreadyEnabled
	}
	if account.TOTPSecretEncrypted == "" {
		return "", ErrTOTPEnrollmentNotStarted
	}

	rawSecret, _, err := s.decryptSecret(account.TOTPSecretEncrypted, accountID)
	if err != nil {
		s.observeEnrollmentCompletion("secret_failed")
		return "", fmt.Errorf("%w: %v", ErrTOTPSecretDecrypt, err)
	}

	// A successful verify hands out a recovery code, so a session alone must
	// not get unlimited guesses at a pending secret: each guess draws the
	// enrollment budget, and each pending secret gets
	// maxPendingEnrollmentAttempts guesses in total, after which it is burnt
	// and guessing again needs the password (StartEnrollment).
	if code == "" {
		s.observeEnrollmentCompletion("invalid_code")
		return "", ErrTOTPInvalidCode
	}
	now := s.now().UTC()
	budget := s.budget(ctx, totpPurposeEnroll, accountID)
	reservation, err := budget.reserve(now)
	if err != nil {
		s.observeEnrollmentCompletion("locked")
		return "", err
	}
	reserved, err := s.store.ReservePendingEnrollmentTOTPAttempt(ctx, accountID, now, maxPendingEnrollmentAttempts)
	if err != nil {
		// No code was checked: a store failure is not the caller's attempt.
		budget.limiter.refund(reservation)
		return "", err
	}
	if !reserved {
		if err := s.store.DiscardPendingTOTPSecret(ctx, accountID, account.TOTPSecretEncrypted); err != nil {
			return "", err // codecov:ignore -- ReservePendingEnrollmentTOTPAttempt just succeeded within this call and the accounts table was read by FindAccountByID above, so failing only this write needs a fake driver (same same-table-multi-step limitation as the RowsAffected/COMMIT deviations in internal/db/fault_injection_test.go).
		}
		s.observeEnrollmentCompletion("locked")
		return "", ErrTOTPEnrollmentDiscarded
	}

	step, ok := security.VerifyTOTPCode([]byte(rawSecret), code, now.Unix())
	if !ok {
		s.observeEnrollmentCompletion("invalid_code")
		return "", ErrTOTPInvalidCode
	}

	claimed, err := s.store.ClaimTOTPStep(ctx, accountID, account.TOTPSecretEncrypted, step)
	if err != nil {
		// A correct code the store failed to claim is not a spent guess: give
		// back the rolling slot and the pending secret's lifetime slot, so a
		// store fault cannot walk the secret toward its discard.
		budget.limiter.refund(reservation)
		_ = s.store.ReleasePendingEnrollmentTOTPAttempt(ctx, accountID, maxPendingEnrollmentAttempts)
		return "", err
	}
	if !claimed {
		s.observeEnrollmentCompletion("replayed")
		return "", ErrTOTPReplayed
	}

	// Generated only after a verified, claimed code: the bcrypt hash is not
	// spent on wrong or replayed codes.
	plainRecovery, recoveryHash, err := security.NewRecoveryCode()
	if err != nil {
		return "", err // codecov:ignore -- crypto-primitive error that cannot occur in practice (see internal/security/password.go's own codecov:ignore annotation on NewRecoveryCode's internal rand.Read).
	}

	// The enable flip keeps totp_last_used_step: the step just claimed above
	// must stay consumed, or this same enrollment code would be accepted again
	// by the login-challenge and disable paths within its two-step window.
	// Other sessions are revoked in the same transaction; the caller's stays
	// valid via currentSessionTokenHash.
	if err := s.store.EnableTOTPAndRotateRecoveryCode(
		ctx,
		accountID,
		account.TOTPSecretEncrypted,
		recoveryHash,
		currentSessionTokenHash,
	); err != nil {
		switch {
		case errors.Is(err, db.ErrSessionRevoked):
			return "", ErrUnauthorized
		case errors.Is(err, db.ErrNotFound):
			return "", ErrUnauthorized // codecov:ignore -- the account would have to be deleted between FindAccountByID above and this write within one synchronous call; a TOCTOU, same class as the managed_bridge_service.go precedents.
		case errors.Is(err, db.ErrConflict):
			return "", ErrTOTPAlreadyEnabled
		case errors.Is(err, db.ErrTOTPPendingSecretChanged):
			s.observeEnrollmentCompletion("invalid_code")
			return "", ErrTOTPInvalidCode
		}
		return "", err
	}

	// A new secret is a fresh guessing space; a budget spent against the
	// previous one must not lock the owner out of the first login.
	budget.succeedInSession(reservation)
	s.clearAccountBudgets(ctx, accountID)
	s.clearCodeFailures(ctx, accountID)

	s.observeEnrollmentCompletion("ok")
	return plainRecovery, nil
}

// Disable verifies the current password AND a current TOTP code, then
// clears the encrypted secret, resets last-used-step, and revokes every
// session of the account. Requiring the password on top of the TOTP code
// keeps a temporarily-borrowed authenticator from being able to remove 2FA
// on its own. The write also needs the caller's session (stepUp's
// SessionTokenHash): a session revoked during the checks disables nothing.
func (s *TOTPService) Disable(
	ctx context.Context,
	accountID string,
	stepUp StepUp,
) error {
	currentPassword, code := stepUp.CurrentPassword, stepUp.TOTPCode

	if !s.Configured() {
		return ErrTOTPNotConfigured
	}

	account, err := s.store.FindAccountByID(ctx, accountID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return ErrUnauthorized
		}
		return err
	}
	if !account.TOTPEnabled {
		return ErrTOTPNotEnabled
	}

	if err := compareCurrentPassword(account.PasswordHash, currentPassword); err != nil {
		return err
	}

	if reservation, err := s.verifyAccountCodeReserved(ctx, account, code, false); err != nil {
		// The claim is bound to the verified secret, so a concurrent disable
		// that committed first surfaces here as a replay. That is a state
		// refusal like the not-enabled check above, so it spends no slot.
		if errors.Is(err, ErrTOTPReplayed) && s.totpNoLongerEnabled(ctx, accountID) {
			s.attempts.refund(reservation)
			return ErrTOTPNotEnabled
		}
		return err
	}

	// One transaction: the secret clears only while the password hash and the
	// secret are still the ones verified above, and the challenges and every
	// session go with it or not at all.
	// A login rehash moves the hash without changing the password, so a miss
	// on a hash the password still matches is retried once.
	verifiedHash := account.PasswordHash
	for attempt := 0; ; attempt++ {
		err = s.store.DisableTOTP(ctx, accountID, stepUp.SessionTokenHash, verifiedHash, account.TOTPSecretEncrypted)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, db.ErrSessionRevoked):
			return ErrUnauthorized
		case errors.Is(err, db.ErrNotFound):
			return ErrUnauthorized // codecov:ignore -- the account would have to be deleted between ClaimTOTPStep above and this write within one synchronous call; a TOCTOU, same class as the managed_bridge_service.go precedents.
		case !errors.Is(err, db.ErrConflict):
			return err
		}
		current, conflictErr := s.disableConflict(ctx, account, verifiedHash, currentPassword)
		if conflictErr != nil {
			return conflictErr
		}
		if attempt > 1 {
			return ErrInvalidCurrentPassword // codecov:ignore -- needs a further hash or ciphertext move (another rehash or re-encryption) between each retry's read and its write within one synchronous call.
		}
		verifiedHash = current.PasswordHash
		account.TOTPSecretEncrypted = current.TOTPSecretEncrypted
	}
}

// disableConflict names what moved under a Disable whose CAS missed: a
// concurrent disable leaves nothing to disable, a disable-and-re-enroll makes
// the verified code belong to a secret that no longer exists, and a password
// change/reset makes the password stale. It returns the fresh row, without
// an error, when only the hash moved and the password still matches it.
func (s *TOTPService) disableConflict(
	ctx context.Context,
	verified models.Account,
	verifiedHash string,
	currentPassword string,
) (models.Account, error) {
	current, err := s.store.FindAccountByID(ctx, verified.ID)
	if err != nil {
		// codecov:ignore:start -- a missing account needs a delete between the conflicting DisableTOTP and this read within one synchronous call (a TOCTOU, same class as the managed_bridge_service.go precedents); any other read failure right after that transaction on "accounts" needs a fake driver.
		if errors.Is(err, db.ErrNotFound) {
			return models.Account{}, ErrUnauthorized
		}
		return models.Account{}, err
		// codecov:ignore:end
	}
	moved := current.TOTPSecretEncrypted != verified.TOTPSecretEncrypted
	switch {
	case !current.TOTPEnabled:
		return models.Account{}, ErrTOTPNotEnabled // codecov:ignore -- a disable that commits before the step claim makes the claim lose (it is bound to the verified secret; Disable re-reads and returns ErrTOTPNotEnabled, covered in TestDisableRacingAStateChange); only one landing between the claim and DisableTOTP within this synchronous call gets here.
	case moved && !s.sameSecretAfterRewrite(current, verified.TOTPSecretEncrypted, verified.ID, s.openedSecret(verified)):
		return models.Account{}, ErrTOTPInvalidCode // codecov:ignore -- as above: a re-enroll before the claim loses it (ErrTOTPReplayed); only one between the claim and DisableTOTP within this synchronous call gets here.
	case !moved && current.PasswordHash == verifiedHash:
		return models.Account{}, ErrInvalidCurrentPassword // codecov:ignore -- the CAS missed, yet hash, flag and secret all read back unchanged: only a change that was reverted between the two statements of this one synchronous call gets here.
	}
	// A re-encryption of the same secret moved only the ciphertext: the
	// verified code still belongs to it, so the write retries against it.
	if current.PasswordHash != verifiedHash && security.ComparePasswordHash(current.PasswordHash, currentPassword) != nil {
		return models.Account{}, ErrInvalidCurrentPassword
	}
	return current, nil
}

// openedSecret is the plaintext of the account's stored ciphertext, or "" when
// no key opens it (which matches no secret).
func (s *TOTPService) openedSecret(account models.Account) string {
	secret, _, err := s.decryptSecret(account.TOTPSecretEncrypted, account.ID)
	if err != nil {
		return "" // codecov:ignore -- its one caller passes the ciphertext the verify already opened under the same keys, so it opens again.
	}
	return secret
}

func (s *TOTPService) totpNoLongerEnabled(ctx context.Context, accountID string) bool {
	current, err := s.store.FindAccountByID(ctx, accountID)
	return err == nil && !current.TOTPEnabled
}

// VerifyAccountCode is the step-up check for an enrolled account on a route
// that already verified the password: it draws the attempt from the in-session
// step-up budget, verifies the code, and claims its step so the same
// code cannot be replayed on any other TOTP path.
func (s *TOTPService) VerifyAccountCode(ctx context.Context, account models.Account, code string) error {
	if !s.Configured() {
		return ErrTOTPNotConfigured
	}
	return s.verifyAccountCode(ctx, account, code)
}

func (s *TOTPService) verifyAccountCode(ctx context.Context, account models.Account, code string) error {
	_, err := s.verifyAccountCodeReserved(ctx, account, code, true)
	return err
}

// VerifyAccountCodeForReset is VerifyAccountCode for the optional code on a
// recovery-code reset: the same check and step claim, drawn from the reset
// budget (totpPurposeReset) instead of the step-up one.
func (s *TOTPService) VerifyAccountCodeForReset(ctx context.Context, account models.Account, code string) error {
	if !s.Configured() {
		return ErrTOTPNotConfigured
	}
	// The keep-TOTP reset write is guarded on the enabled flag, not on the
	// ciphertext, so a secret read under a previous key may be re-encrypted.
	_, err := s.verifyAccountCodeForPurpose(ctx, totpPurposeReset, account, code, true)
	return err
}

// verifyAccountCodeReserved is verifyAccountCode that, on ErrTOTPReplayed,
// also returns the slot the verified code drew, for a caller that turns the
// lost claim into a state refusal and refunds it. On any other outcome the
// reservation is the zero value, whose refund is a no-op. reencrypt is false
// for a caller whose next write is guarded on the ciphertext it read (Disable):
// rewriting it first would make that guard miss.
func (s *TOTPService) verifyAccountCodeReserved(ctx context.Context, account models.Account, code string, reencrypt bool) (totpReservation, error) {
	return s.verifyAccountCodeForPurpose(ctx, totpPurposeStepUp, account, code, reencrypt)
}

func (s *TOTPService) verifyAccountCodeForPurpose(ctx context.Context, purpose totpPurpose, account models.Account, code string, reencrypt bool) (totpReservation, error) {
	// An absent code is a client that does not know the step-up exists, not
	// a guess: refuse it without spending a slot of the owner's window.
	if code == "" {
		return totpReservation{}, ErrTOTPInvalidCode
	}

	rawSecret, underPrevious, err := s.decryptSecret(account.TOTPSecretEncrypted, account.ID)
	if err != nil {
		return totpReservation{}, fmt.Errorf("%w: %v", ErrTOTPSecretDecrypt, err)
	}

	now := s.now().UTC()
	budget := s.budget(ctx, purpose, account.ID)
	reservation, err := budget.reserve(now)
	if err != nil {
		return totpReservation{}, err
	}

	step, ok := security.VerifyTOTPCode([]byte(rawSecret), code, now.Unix())
	if !ok {
		return totpReservation{}, ErrTOTPInvalidCode
	}

	claimed, claimedOn, err := s.claimStepAcrossRewrite(ctx, account.ID, account.TOTPSecretEncrypted, rawSecret, step)
	if err != nil {
		// A correct code the store failed to claim is not a spent guess.
		budget.limiter.refund(reservation)
		return totpReservation{}, err
	}
	if !claimed {
		return reservation, ErrTOTPReplayed
	}
	if underPrevious && reencrypt && claimedOn == account.TOTPSecretEncrypted {
		s.reencryptSecret(ctx, account.ID, account.TOTPSecretEncrypted, rawSecret)
	}
	budget.succeedInSession(reservation)
	return totpReservation{}, nil
}

// IssueChallengeForVerifiedPassword mints a short-lived TOTP login challenge
// for an account that just passed password verification against
// verifiedPasswordHash. The plaintext challenge id is returned to the caller;
// only the SHA-256 hash is persisted, so a leaked db row cannot be replayed
// without the issuer's response body. The challenge is stored only while the
// password hash is unchanged and TOTP still enabled; otherwise
// errLoginStateMoved, which Login answers by verifying once more.
func (s *TOTPService) IssueChallengeForVerifiedPassword(
	ctx context.Context,
	accountID string,
	verifiedPasswordHash string,
) (challengeID string, expiresAt time.Time, err error) {
	plain, hash, tokenErr := security.NewOpaqueToken()
	if tokenErr != nil {
		return "", time.Time{}, tokenErr // codecov:ignore -- crypto/rand.Read failing is not deterministically injectable in-process without swapping the package-level Reader, a global-state hack that would risk polluting concurrent tests; a crypto-primitive error that cannot occur in practice (see internal/security/token.go's own codecov:ignore annotation on NewOpaqueToken's internal rand.Read).
	}

	// A fresh login challenge supersedes any earlier in-flight (or already
	// expired) challenge for this account: only the newest is valid, and the
	// row count stays bounded to one per account instead of growing with
	// every uncompleted login attempt. The store deletes the old ones in the
	// same transaction as the insert, so racing issues leave exactly one.

	now := s.now().UTC()
	expiresAt = now.Add(TOTPChallengeTTL)
	if storeErr := s.store.CreateTOTPChallengeForVerifiedPassword(ctx, models.TOTPChallenge{
		ChallengeIDHash: hash,
		AccountID:       accountID,
		CreatedAt:       now,
		ExpiresAt:       expiresAt,
	}, verifiedPasswordHash); storeErr != nil {
		if errors.Is(storeErr, db.ErrNotFound) {
			return "", time.Time{}, errLoginStateMoved
		}
		return "", time.Time{}, storeErr
	}

	return plain, expiresAt, nil
}

// VerifyChallenge consumes a TOTP login challenge and a code; on success it
// claims the matching TOTP step, deletes the challenge, and creates a fresh
// session for the account. Errors are deliberately specific enough to drive
// retry vs. restart UX (invalid_code is retryable in-place; challenge_invalid
// means the caller must start over). Once the challenge row is found, an error
// comes with a result that holds only its AccountID, for the security log; the
// caller never sends it.
func (s *TOTPService) VerifyChallenge(
	ctx context.Context,
	challengeID string,
	code string,
) (AuthResult, error) {
	if !s.Configured() {
		return AuthResult{}, ErrTOTPNotConfigured
	}

	challenge, err := s.store.FindTOTPChallengeByHash(ctx, security.HashToken(challengeID))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.observeChallengeCompletion("challenge_invalid")
			return AuthResult{}, ErrTOTPChallengeInvalid
		}
		return AuthResult{}, err
	}

	result, err := s.verifyFoundChallenge(ctx, challenge, challengeID, code)
	if err != nil {
		return AuthResult{AccountID: challenge.AccountID}, err
	}
	return result, nil
}

func (s *TOTPService) verifyFoundChallenge(
	ctx context.Context,
	challenge models.TOTPChallenge,
	challengeID string,
	code string,
) (AuthResult, error) {
	now := s.now().UTC()
	if !challenge.ExpiresAt.After(now) || challenge.FailedAttempts >= maxTOTPChallengeFailedAttempts {
		// An exhausted challenge whose best-effort burn failed is dead too:
		// refuse it before the decrypt and the sign-in budget. Best-effort
		// prune of the dead row; the terminal error stands either way.
		_ = s.store.DeleteTOTPChallengeByHash(ctx, security.HashToken(challengeID))
		s.observeChallengeCompletion("challenge_invalid")
		return AuthResult{}, ErrTOTPChallengeInvalid
	}

	account, err := s.store.FindAccountByID(ctx, challenge.AccountID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.observeChallengeCompletion("challenge_invalid")
			return AuthResult{}, ErrTOTPChallengeInvalid
		}
		return AuthResult{}, err
	}
	if !account.TOTPEnabled || account.TOTPSecretEncrypted == "" {
		// Challenge stale: 2FA was disabled between Login and this call.
		_ = s.store.DeleteTOTPChallengeByHash(ctx, security.HashToken(challengeID))
		s.observeChallengeCompletion("challenge_invalid")
		return AuthResult{}, ErrTOTPChallengeInvalid
	}

	// Over the session-issue budget: answer as for a wrong code (same status
	// and body) before the code is checked, so a right and a wrong code are
	// indistinguishable. No step is claimed and no failed attempt is counted.
	if s.auth.sessionIssueBudgetFull(account.ID) {
		s.observeChallengeCompletion("invalid_code")
		return AuthResult{}, ErrTOTPInvalidCode
	}

	rawSecret, underPrevious, err := s.decryptSecret(account.TOTPSecretEncrypted, account.ID)
	if err != nil {
		s.observeChallengeCompletion("secret_failed")
		return AuthResult{}, fmt.Errorf("%w: %v", ErrTOTPSecretDecrypt, err)
	}

	budget := s.budget(ctx, totpPurposeSignIn, account.ID)
	reservation, err := budget.reserve(now)
	if err != nil {
		s.observeChallengeCompletion("locked")
		return AuthResult{}, err
	}

	step, ok := security.VerifyTOTPCode([]byte(rawSecret), code, now.Unix())
	if !ok {
		// Per-challenge attempt counter caps online brute force at
		// `maxTOTPChallengeFailedAttempts` guesses for the lifetime of a
		// single challenge id. Once the ceiling is crossed we burn the
		// challenge — the caller must restart from password login.
		failedAttempts, incrErr := s.store.IncrementTOTPChallengeFailedAttempts(
			ctx,
			security.HashToken(challengeID),
		)
		if incrErr != nil {
			if errors.Is(incrErr, db.ErrNotFound) {
				s.observeChallengeCompletion("challenge_invalid")
				return AuthResult{}, ErrTOTPChallengeInvalid // codecov:ignore -- the challenge row would need to be deleted by a second, concurrent request between this VerifyChallenge call's own wrong-code check and this increment step, within one synchronous call; a TOCTOU not deterministically reachable in-process without a fragile hack (see testing rules), same class as the managed_bridge_service.go precedents.
			}
			return AuthResult{}, incrErr
		}
		if failedAttempts >= maxTOTPChallengeFailedAttempts {
			// Best-effort burn of the exhausted challenge; the caller must
			// restart from password login regardless of the delete outcome.
			_ = s.store.DeleteTOTPChallengeByHash(ctx, security.HashToken(challengeID))
			s.observeChallengeCompletion("burnt")
			return AuthResult{}, ErrTOTPChallengeInvalid
		}
		s.observeChallengeCompletion("invalid_code")
		return AuthResult{}, ErrTOTPInvalidCode
	}

	claimed, claimedOn, err := s.claimStepAcrossRewrite(ctx, account.ID, account.TOTPSecretEncrypted, rawSecret, step)
	if err != nil {
		// A correct code the store failed to claim is not a spent guess.
		budget.limiter.refund(reservation)
		return AuthResult{}, err
	}
	if !claimed {
		s.observeChallengeCompletion("replayed")
		return AuthResult{}, ErrTOTPReplayed
	}
	if underPrevious && claimedOn == account.TOTPSecretEncrypted {
		s.reencryptSecret(ctx, account.ID, account.TOTPSecretEncrypted, rawSecret)
	}

	result, err := s.auth.createSessionConsumingChallenge(ctx, account.ID, security.HashToken(challengeID))
	if err != nil {
		// A right code is not a spent guess, but without a session it is no
		// sign-in either: the client's earlier failures stay counted.
		budget.limiter.refund(reservation)
		if errors.Is(err, ErrTOTPChallengeInvalid) {
			s.observeChallengeCompletion("challenge_invalid")
		}
		return AuthResult{}, err
	}
	budget.succeedSignIn(reservation)

	s.observeChallengeCompletion("ok")
	return result, nil
}

// clearAccountBudgets drops the account buckets of the budgets that check a
// code against the enrolled secret, and this caller's client buckets of them:
// failures counted against a previous secret say nothing about the new one.
func (s *TOTPService) clearAccountBudgets(ctx context.Context, accountID string) {
	signIn := s.budget(ctx, totpPurposeSignIn, accountID)
	stepUp := s.budget(ctx, totpPurposeStepUp, accountID)
	reset := s.budget(ctx, totpPurposeReset, accountID)
	s.attempts.reset(signIn.client, signIn.account, stepUp.client, stepUp.account, reset.client, reset.account)
}

// clearCodeFailures drops the pending secret's lifetime count. It is
// best-effort: a failed delete leaves the count standing, which errs toward
// the stricter limit.
func (s *TOTPService) clearCodeFailures(ctx context.Context, accountID string) {
	_ = s.store.ResetTOTPFailures(ctx, accountID)
}

// SetPreviousSecretKeys installs the earlier field-encryption keys a stored
// secret may still be encrypted under, newest first. They are read-only: every
// new ciphertext is written under the current key.
func (s *TOTPService) SetPreviousSecretKeys(keys [][]byte) {
	s.previousKeys = keys
}

// decryptSecret opens a stored TOTP secret with the current key, then each
// previous key in order; GCM authentication tells a wrong key from the right
// one. underPrevious reports that a previous key opened it, so the caller can
// re-encrypt it under the current key once a code has verified. When no key
// opens it the error is the current key's, as before.
func (s *TOTPService) decryptSecret(encrypted, accountID string) (secret string, underPrevious bool, err error) {
	aad := aadForTOTPSecret(accountID)
	secret, err = security.DecryptField(encrypted, s.secretKey, aad)
	if err == nil {
		return secret, false, nil
	}
	for _, key := range s.previousKeys {
		if previousSecret, previousErr := security.DecryptField(encrypted, key, aad); previousErr == nil {
			s.observePreviousKey("read")
			return previousSecret, true, nil
		}
	}
	return "", false, err
}

// claimStepAcrossRewrite claims the step against the ciphertext the caller
// read. The claim is guarded on that ciphertext, so a concurrent request that
// re-encrypted the same secret under the current key makes it lose without the
// code being a replay. On a lost claim it re-reads the account and, when the
// ciphertext moved and opens to the same secret, claims once more against the
// new ciphertext. claimedOn is the ciphertext the claim landed on.
func (s *TOTPService) claimStepAcrossRewrite(ctx context.Context, accountID, ciphertext, secret string, step int64) (claimed bool, claimedOn string, err error) {
	claimed, err = s.store.ClaimTOTPStep(ctx, accountID, ciphertext, step)
	if err != nil || claimed {
		return claimed, ciphertext, err
	}
	current, readErr := s.store.FindAccountByID(ctx, accountID)
	if readErr != nil || !s.sameSecretAfterRewrite(current, ciphertext, accountID, secret) {
		return false, ciphertext, nil
	}
	claimed, err = s.store.ClaimTOTPStep(ctx, accountID, current.TOTPSecretEncrypted, step)
	return claimed, current.TOTPSecretEncrypted, err
}

// sameSecretAfterRewrite reports whether the account's TOTP ciphertext moved
// off the one read and opens to the same secret: a re-encryption under the
// current key, not a disable or a re-enrollment.
func (s *TOTPService) sameSecretAfterRewrite(current models.Account, readCiphertext, accountID, secret string) bool {
	if !current.TOTPEnabled || current.TOTPSecretEncrypted == "" || current.TOTPSecretEncrypted == readCiphertext {
		return false
	}
	currentSecret, _, err := s.decryptSecret(current.TOTPSecretEncrypted, accountID)
	return err == nil && subtle.ConstantTimeCompare([]byte(currentSecret), []byte(secret)) == 1
}

// reencryptSecret rewrites a secret that decrypted under a previous key as a
// ciphertext under the current key. It runs only after the code verified and
// its step was claimed, and is best-effort: a failure leaves the old
// ciphertext, which the previous key still opens, and never fails the verify.
// The write is guarded on the ciphertext the caller read, so a disable or a
// re-enrollment in between is not overwritten.
func (s *TOTPService) reencryptSecret(ctx context.Context, accountID, oldEncrypted, secret string) {
	result := "reencrypt_failed"
	if fresh, err := security.EncryptField(secret, s.secretKey, aadForTOTPSecret(accountID)); err == nil {
		if replaced, err := s.store.ReplaceTOTPSecretCiphertext(ctx, accountID, oldEncrypted, fresh); err == nil && replaced {
			result = "reencrypted"
		}
	}
	s.observePreviousKey(result)
}

// aadForTOTPSecret returns the AEAD aad that binds an encrypted TOTP secret
// to a single account row. Including the account id prevents a swap of one
// account's ciphertext into another row from being accepted by DecryptField.
func aadForTOTPSecret(accountID string) []byte {
	return []byte("ovumcy.sync-community.field.totp_secret:" + accountID)
}
