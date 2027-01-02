package services

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/opaque"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

var ErrInvalidRegistrationInput = errors.New("invalid_registration_input")
var ErrRegistrationFailed = errors.New("registration_failed")
var ErrInvalidCredentials = errors.New("invalid_credentials")
var ErrUnauthorized = errors.New("unauthorized")
var ErrInvalidCurrentPassword = errors.New("invalid_current_password")

// ErrRecoveryCodeChanged: the recovery code or the password moved while a
// regeneration was in flight and the caller's session is still live, so the
// regeneration wrote nothing.
var ErrRecoveryCodeChanged = errors.New("recovery_code_changed")

// ErrAccountLimitReached: MAX_ACCOUNTS self-hosted accounts already exist.
var ErrAccountLimitReached = errors.New("account_limit_reached")

// ErrManagedAccountDeleteViaBridge refuses a managed session's own account
// deletion: only the bridge purge erases a managed account.
var ErrManagedAccountDeleteViaBridge = errors.New("managed_account_delete_via_bridge")
var ErrNewPasswordMustDiffer = errors.New("new_password_must_differ")
var ErrWeakNewPassword = errors.New("weak_new_password")
var ErrInvalidRecoveryCredentials = errors.New("invalid_recovery_credentials")
var ErrInvalidResetToken = errors.New("invalid_reset_token")

// PasswordResetTokenTTL is how long an issued reset token stays valid.
// 30 minutes is short enough that a leaked token has bounded value and long
// enough that an owner can move between the reset email/SMS surface (the
// operator-provided out-of-band channel) and the new-password screen.
const PasswordResetTokenTTL = 30 * time.Minute

// TOTPChallengeIssuer is implemented by services that can mint a TOTP login
// challenge after a successful password verification, and verify a step-up
// code for an enrolled account. AuthService delegates to it instead of
// importing the TOTPService directly so the dependency graph stays
// one-directional (totp -> auth -> store).
type TOTPChallengeIssuer interface {
	IssueChallengeForVerifiedPassword(ctx context.Context, accountID string, verifiedPasswordHash string) (challengeID string, expiresAt time.Time, err error)
	VerifyAccountCode(ctx context.Context, account models.Account, code string) error
	// VerifyAccountCodeForReset is the same check on the reset path's own
	// budget, separate from the sign-in and step-up budgets.
	VerifyAccountCodeForReset(ctx context.Context, account models.Account, code string) error
}

// DefaultMaxSessionsPerAccount is the per-account live-session ceiling
// (MAX_SESSIONS_PER_ACCOUNT): twice the default MAX_DEVICES, so every device
// keeps a session with room for re-logins before the oldest is revoked.
const DefaultMaxSessionsPerAccount = 10

type AuthService struct {
	store          *db.Store
	sessionTTL     time.Duration
	maxSessions    int
	maxAccounts    int
	now            func() time.Time
	hashPassword   func(string) (string, error)
	rehashPassword func(string) (string, error)
	totpChallenges TOTPChallengeIssuer
	opaque         *opaque.Server
	// sessionIssueGate charges one issued session to the account's budget
	// (nil = unmetered) and reports whether it fit; refund gives the slot back
	// when no session was written after all.
	sessionIssueGate func(accountID string) (refund func(), ok bool)
	// sessionIssuePeek reports a full budget without charging it. It runs
	// BEFORE the password or code check, and a full budget is answered as a
	// wrong credential, so it tells a guesser nothing about the credential
	// or the account.
	sessionIssuePeek func(accountID string) (full bool)
	// deviceLoginGate is the account-wide budget of the device login path (nil
	// = unmetered): see SetDeviceLoginGate.
	deviceLoginGate func(accountID string) (refund func(), ok bool)
	// resetTOTPDelay is how long a code-less recovery-code reset of a
	// TOTP-enrolled account is held; zero reads as
	// DefaultPasswordResetTOTPDelay.
	resetTOTPDelay time.Duration
}

// SetDeviceLoginGate installs the account-wide budget a login past the
// identifier budget draws on once its named device is confirmed attached. It
// charges one attempt and reports whether it fit; refund gives the slot back
// when the attempt issued a session.
func (s *AuthService) SetDeviceLoginGate(gate func(accountID string) (refund func(), ok bool)) {
	s.deviceLoginGate = gate
}

// SetSessionIssueGate installs the per-account budget a password login and a
// TOTP-challenge completion draw on before they write a session. The managed
// bridge mint and registration never consult it.
func (s *AuthService) SetSessionIssueGate(
	peek func(accountID string) (full bool),
	gate func(accountID string) (refund func(), ok bool),
) {
	s.sessionIssuePeek = peek
	s.sessionIssueGate = gate
}

// sessionIssueBudgetFull reports whether the account's budget is already
// spent, without charging it.
func (s *AuthService) sessionIssueBudgetFull(accountID string) bool {
	return s.sessionIssuePeek != nil && s.sessionIssuePeek(accountID)
}

// chargeSessionIssueBudget draws one session after the credentials verified.
// A false here means the peek passed but concurrent sign-ins filled the budget
// meanwhile; only a correct password or code reaches it, the window is bounded
// by the holder's own concurrency, and the caller answers it as a wrong
// credential like the peek does. The returned refund (never nil) gives the
// slot back when the session write then fails: the budget meters issued
// sessions, not attempts that reached the store.
func (s *AuthService) chargeSessionIssueBudget(accountID string) (refund func(), ok bool) {
	if s.sessionIssueGate == nil {
		return func() {}, true
	}
	refund, ok = s.sessionIssueGate(accountID)
	if refund == nil {
		refund = func() {}
	}
	return refund, ok
}

type AuthResult struct {
	AccountID        string    `json:"account_id"`
	SessionToken     string    `json:"session_token"`
	SessionExpiresAt time.Time `json:"session_expires_at"`
	// RecoveryCode is the plaintext account-level recovery code. It is set
	// only on `Register` responses (the single moment we surface it). Login
	// and managed-bridge sessions leave this field empty.
	RecoveryCode string `json:"recovery_code,omitempty"`
	// TOTPChallenge is non-nil ONLY when password verification succeeded but
	// the account has TOTP enabled. In that case the session token fields are
	// empty and the caller must complete `POST /auth/totp/challenge` with
	// this challenge id before any session is issued.
	TOTPChallenge *AuthTOTPChallenge `json:"totp_challenge,omitempty"`
	// PhraseFingerprintHex is set only on managed-bridge mints, and only
	// while a recovery-key package is stored: its phrase fingerprint.
	PhraseFingerprintHex *string `json:"phrase_fingerprint_hex,omitempty"`
}

// AuthTOTPChallenge is the wire shape of a pending TOTP login second factor.
// The challenge id is single-use and short-lived (`TOTPChallengeTTL`).
type AuthTOTPChallenge struct {
	ChallengeID        string    `json:"challenge_id"`
	ChallengeExpiresAt time.Time `json:"challenge_expires_at"`
}

// PasswordResetResult is returned from ResetPassword. It carries the newly
// rotated recovery code so the owner sees the new one immediately after
// completing reset.
type PasswordResetResult struct {
	RecoveryCode string `json:"recovery_code"`
	// AccountID names the reset account for the security event; never sent.
	AccountID string `json:"-"`
	// ResetState is PasswordResetStateCompleted when the reset took effect
	// now, PasswordResetStatePending when a TOTP-enrolled account's reset is
	// held for its delay. When pending, RecoveryCode is the code the account
	// holds once the reset completes, EffectiveAt is when it may, and the old
	// password and recovery code stand until then.
	ResetState  string     `json:"reset_state"`
	EffectiveAt *time.Time `json:"effective_at,omitempty"`
}

// Reset states reported by ResetPasswordWithTOTP.
const (
	PasswordResetStateCompleted = "completed"
	PasswordResetStatePending   = "pending"
)

// ForgotPasswordResult is returned from a successful ForgotPassword call.
// The plaintext reset token must be carried to the new-password screen by
// the caller; it is never persisted on the server in plaintext.
type ForgotPasswordResult struct {
	ResetToken          string    `json:"reset_token"`
	ResetTokenExpiresAt time.Time `json:"reset_token_expires_at"`
	// AccountID names the account for the security event; never sent.
	AccountID string `json:"-"`
	// TOTPRequiredForImmediateReset is true when the account has TOTP
	// enabled: the reset then takes effect at once only with a current TOTP
	// code, and is otherwise held for its delay. Reported only after the
	// recovery code verified.
	TOTPRequiredForImmediateReset bool `json:"totp_required_for_immediate_reset"`
}

func NewAuthService(store *db.Store, sessionTTL time.Duration) *AuthService {
	return &AuthService{
		store:        store,
		sessionTTL:   sessionTTL,
		maxSessions:  DefaultMaxSessionsPerAccount,
		now:          time.Now,
		hashPassword: security.HashPassword,
		// The login-time cost upgrade re-hashes a password that just verified,
		// so it skips the strength policy a legacy password may predate.
		rehashPassword: security.HashPasswordForRehash,
	}
}

// SetMaxSessionsPerAccount sets the live-session ceiling: every login,
// TOTP-challenge completion and managed-bridge mint past it revokes the
// account's oldest sessions in the minting transaction. A non-positive value
// makes every mint fail (db.ErrInvalidMaxSessions); config validation keeps
// it positive.
func (s *AuthService) SetMaxSessionsPerAccount(maxSessions int) {
	s.maxSessions = maxSessions
}

// SetMaxAccounts caps the self-hosted accounts Register may create
// (<= 0: unlimited). Managed-bridge mints are not counted.
func (s *AuthService) SetMaxAccounts(maxAccounts int) {
	s.maxAccounts = maxAccounts
}

// AttachTOTPChallengeIssuer wires the TOTP login second-factor flow. When
// non-nil and the account has TOTP enabled, Login returns a TOTP challenge
// instead of a session token. When nil (the default), Login on a TOTP-enabled
// account fails closed with ErrTOTPNotConfigured instead of issuing a
// password-only session, so an enrolled account is never silently downgraded
// to single-factor auth on a server with no field encryption key configured.
// Accounts without TOTP enabled are unaffected and log in normally.
func (s *AuthService) AttachTOTPChallengeIssuer(issuer TOTPChallengeIssuer) {
	s.totpChallenges = issuer
}

func (s *AuthService) Register(ctx context.Context, login string, password string) (AuthResult, error) {
	normalizedLogin := security.NormalizeLogin(login)
	if !security.ValidateLogin(normalizedLogin) {
		return AuthResult{}, ErrInvalidRegistrationInput
	}

	if err := security.ValidatePasswordForLogin(password, normalizedLogin); err != nil {
		return AuthResult{}, ErrInvalidRegistrationInput
	}

	return s.createAccount(ctx, normalizedLogin, func() (string, error) {
		passwordHash, err := s.hashPassword(password)
		if errors.Is(err, security.ErrWeakPassword) {
			return "", ErrInvalidRegistrationInput
		}
		return passwordHash, err
	})
}

// createAccount registers normalizedLogin with the credential that
// makeCredential returns and issues the first session.
func (s *AuthService) createAccount(ctx context.Context, normalizedLogin string, makeCredential func() (string, error)) (AuthResult, error) {
	// A full cap refuses before bcrypt, so a spent server spends no hash per
	// request. The refusal does not depend on the login, so it reveals
	// nothing; the capped INSERT below stays the authority against a race.
	if s.maxAccounts > 0 {
		count, err := s.store.CountSelfHostedAccounts(ctx)
		if err != nil {
			return AuthResult{}, err // codecov:ignore -- a COUNT on the open store fails only when the database itself does, the same class as the INSERT error below.
		}
		if count >= s.maxAccounts {
			return AuthResult{}, ErrAccountLimitReached
		}
	}

	credential, err := makeCredential()
	if err != nil {
		return AuthResult{}, err
	}

	recoveryCode, recoveryCodeHash, err := security.NewRecoveryCode()
	if err != nil {
		return AuthResult{}, err // codecov:ignore -- crypto-primitive error that cannot occur in practice (see internal/security/password.go's own codecov:ignore annotation on NewRecoveryCode's internal rand.Read).
	}

	accountID, err := security.NewIdentifier()
	if err != nil {
		return AuthResult{}, err // codecov:ignore -- crypto-primitive error that cannot occur in practice (see internal/security/token.go's own codecov:ignore annotation on NewIdentifier's internal rand.Read).
	}

	now := s.now().UTC()
	session, result, err := s.newSession(accountID, now)
	if err != nil {
		return AuthResult{}, err // codecov:ignore -- newSession fails only on a crypto-primitive error that cannot occur in practice (see its own codecov:ignore annotations).
	}
	err = s.store.CreateAccountWithSessionCapped(ctx, models.Account{
		ID:               accountID,
		Login:            normalizedLogin,
		PasswordHash:     credential,
		RecoveryCodeHash: recoveryCodeHash,
		Mode:             "self_hosted",
		PremiumActive:    false,
		CreatedAt:        now,
	}, session, s.maxAccounts)
	if err != nil {
		if errors.Is(err, db.ErrConflict) {
			return AuthResult{}, ErrRegistrationFailed
		}
		if errors.Is(err, db.ErrAccountLimit) {
			return AuthResult{}, ErrAccountLimitReached
		}
		return AuthResult{}, err
	}
	result.RecoveryCode = recoveryCode
	return result, nil
}

// errLoginStateMoved: the account's password hash or TOTP state changed
// between the login's verify and its session/challenge insert.
var errLoginStateMoved = errors.New("login_state_moved")

func (s *AuthService) Login(ctx context.Context, login string, password string) (AuthResult, error) {
	return s.LoginFromDevice(ctx, login, password, "")
}

// LoginFromDevice is Login for a caller whose login-identifier budget is
// spent and who names a device. It proceeds only when the password is right
// AND deviceID is attached to the account; an unattached device is answered
// as a wrong password (same error, one equalization, no distinct path), so the
// device check tells a guesser nothing about the password. An empty deviceID
// is the plain Login.
func (s *AuthService) LoginFromDevice(ctx context.Context, login string, password string, deviceID string) (AuthResult, error) {
	result, err := s.login(ctx, login, password, deviceID)
	if errors.Is(err, errLoginStateMoved) {
		// Verify once more against the fresh row: a concurrent rehash or TOTP
		// enrollment then succeeds (or yields a challenge), while a password
		// change or reset rejects the old password.
		result, err = s.login(ctx, login, password, deviceID)
		if errors.Is(err, errLoginStateMoved) {
			return AuthResult{}, ErrInvalidCredentials
		}
	}
	return result, err
}

func (s *AuthService) login(ctx context.Context, login string, password string, requiredDeviceID string) (AuthResult, error) {
	account, err := s.store.FindAccountByLogin(ctx, security.NormalizeLogin(login))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			// Equalize timing so an attacker cannot distinguish an unknown
			// login from a wrong password by measuring response latency.
			equalizePasswordTiming(password)
			return AuthResult{}, ErrInvalidCredentials
		}
		return AuthResult{}, err
	}

	if bridgeOnly(account) {
		// Managed-bridge accounts (login "managed:<id>", see
		// managed_bridge_service.go) store the non-bcrypt "managed_service_only"
		// sentinel as PasswordHash — they never authenticate via password, only
		// through the managed bridge session exchange. Comparing a real password
		// against that sentinel fails while bcrypt is still parsing the hash,
		// before any KDF rounds run, which is far cheaper than a real cost-12
		// compare and would let an attacker fingerprint "managed:" accounts by
		// response latency. Equalize so this path costs the same as every other
		// invalid-credentials path (CWE-208).
		equalizePasswordTiming(password)
		return AuthResult{}, ErrInvalidCredentials
	}

	// A held reset whose delay has passed is completed before the password is
	// checked, so this attempt is judged against the credentials the account
	// holds from that moment.
	account, err = s.completeDuePendingReset(ctx, account)
	if err != nil {
		return AuthResult{}, err
	}

	// Over the session-issue budget: answer every attempt, right password or
	// wrong, exactly as a wrong password (same error, one equalization),
	// before comparing. An unknown login gets the same answer, so an existing
	// over-limit account, an unknown login and a wrong password are
	// indistinguishable.
	if s.sessionIssueBudgetFull(account.ID) {
		equalizePasswordTiming(password)
		return AuthResult{}, ErrInvalidCredentials
	}

	// A login past the identifier budget must come from a device attached to
	// this account. A missing device is answered exactly as a wrong password,
	// after the one equalization, so a right password from an unknown device
	// is indistinguishable from a wrong one.
	//
	// Device ids are not secrets (a session holder lists them), so the device
	// path is also bounded per account: once an attached device is confirmed,
	// the attempt draws on one account-wide budget before any compare, and a
	// spent budget is answered as a wrong password without one. A stranger's
	// invented ids never reach the charge.
	refundDevicePath := func() {}
	if requiredDeviceID != "" {
		if _, err := s.store.FindDevice(ctx, account.ID, requiredDeviceID); err != nil {
			if errors.Is(err, db.ErrNotFound) {
				equalizePasswordTiming(password)
				return AuthResult{}, ErrInvalidCredentials
			}
			return AuthResult{}, err
		}
		if s.deviceLoginGate != nil {
			refund, ok := s.deviceLoginGate(account.ID)
			if !ok {
				equalizePasswordTiming(password)
				return AuthResult{}, ErrInvalidCredentials
			}
			if refund != nil {
				refundDevicePath = refund
			}
		}
	}

	if !security.IsPasswordHash(account.PasswordHash) {
		// An OPAQUE record, which no password matches here. The compare below
		// would fail on it before any bcrypt work and so tell such an account
		// from an unknown login.
		equalizePasswordTiming(password)
		return AuthResult{}, ErrInvalidCredentials
	}
	if err := security.ComparePasswordHash(account.PasswordHash, password); err != nil {
		return AuthResult{}, ErrInvalidCredentials
	}

	// Transparent hash-cost upgrade. Accounts hashed before a cost bump still
	// verify (bcrypt embeds the cost per hash) but keep comparing at their
	// old, cheaper cost, which is timing-distinguishable from the current-cost
	// equalization placeholder on unknown-login paths. After a successful
	// verification — and before the TOTP branch, so the challenge path
	// upgrades too — re-hash at the current cost. Strictly best-effort: a
	// failed re-hash or a failed persist must never fail a login that already
	// verified, so both errors are deliberately discarded (this service also
	// never logs, and a hash-upgrade skip is not an auth event). The write is
	// a CAS on the verified hash: a password change that lands during the
	// re-hash wins, and the upgrade is skipped. The session or challenge below
	// is minted only while the stored hash and TOTP state are still the ones
	// verified here.
	verifiedHash := account.PasswordHash
	if security.PasswordHashNeedsRehash(account.PasswordHash) {
		if upgradedHash, rehashErr := s.rehashPassword(password); rehashErr == nil {
			if s.store.UpgradeAccountPasswordHash(ctx, account.ID, account.PasswordHash, upgradedHash) == nil {
				verifiedHash = upgradedHash
			}
		}
	}

	result, err := s.signInVerified(ctx, account, verifiedHash)
	if errors.Is(err, errLoginStateMoved) || (err == nil && result.TOTPChallenge == nil) {
		// A session was issued, or the state moved under a verified password and
		// LoginFromDevice verifies once more (charging again): only failures and
		// challenges keep the device-path charge.
		refundDevicePath()
	}
	return result, err
}

// signInVerified ends a sign-in whose password was verified against
// verifiedCredential: with a session, or with a challenge when the account has
// TOTP enabled. errLoginStateMoved when the credential or TOTP changed since.
func (s *AuthService) signInVerified(ctx context.Context, account models.Account, verifiedCredential string) (AuthResult, error) {
	if account.TOTPEnabled {
		if s.totpChallenges == nil {
			// Fail closed. The account opted into TOTP 2FA, but this server has
			// no field encryption key configured, so the second factor cannot
			// be issued or verified. Refuse the login instead of silently
			// downgrading an enrolled account to password-only auth. A
			// locked-out owner recovers through the recovery-code password
			// reset, which clears TOTP once its delay has passed (see
			// ResetPasswordWithTOTP), or the operator restores the key.
			return AuthResult{}, ErrTOTPNotConfigured
		}
		challengeID, expiresAt, issueErr := s.totpChallenges.IssueChallengeForVerifiedPassword(ctx, account.ID, verifiedCredential)
		if issueErr != nil {
			return AuthResult{}, issueErr
		}
		return AuthResult{
			AccountID: account.ID,
			TOTPChallenge: &AuthTOTPChallenge{
				ChallengeID:        challengeID,
				ChallengeExpiresAt: expiresAt,
			},
		}, nil
	}

	return s.createSessionForVerifiedPassword(ctx, account.ID, verifiedCredential)
}

// sessionIdle reports whether session has gone unused for the idle bound at
// now; a zero bound disables it. It is the in-process twin of the idle clause
// the store's session guards apply, with the same boundary: a session last
// seen exactly idle ago is no longer live.
func sessionIdle(session models.Session, idle time.Duration, now time.Time) bool {
	return idle > 0 && !session.LastSeenAt.Add(idle).After(now)
}

// innermostError follows the %w chain so a log line can name the cause's type
// instead of the fmt wrapper every store error carries.
func innermostError(err error) error {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return err
		}
		err = next
	}
}

func (s *AuthService) Authenticate(ctx context.Context, sessionToken string) (models.Account, error) {
	if sessionToken == "" {
		return models.Account{}, ErrUnauthorized
	}

	session, err := s.store.FindSessionByTokenHash(ctx, security.HashToken(sessionToken))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return models.Account{}, ErrUnauthorized
		}
		return models.Account{}, err
	}

	now := s.now().UTC()
	if !session.ExpiresAt.After(now) || sessionIdle(session, s.store.SessionIdleTTL(), now) {
		return models.Account{}, ErrUnauthorized
	}

	// last_seen_at drives the idle bound, but a failed write (a busy or
	// read-only database) must not turn a valid session into a 500 on every
	// authenticated route: it only leaves the idle window where it was. Only
	// the error's type is logged.
	if err := s.store.TouchSession(ctx, session.ID, now); err != nil {
		// codecov:ignore:start -- a genuine TOCTOU: a concurrent revoke
		// between lookup and touch, same class as the
		// managed_bridge_service.go precedents.
		if errors.Is(err, db.ErrNotFound) {
			// Do not hand out an account for a session that no longer exists.
			return models.Account{}, ErrUnauthorized
		}
		// codecov:ignore:end
		logging.Failuref(ctx, "session touch failed: %T", innermostError(err))
	}

	account, err := s.store.FindAccountByID(ctx, session.AccountID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return models.Account{}, ErrUnauthorized
		}
		return models.Account{}, err
	}

	return account, nil
}

// ChangePassword verifies the caller's current password, rehashes the new
// password, rotates the recovery code, and revokes every session belonging to
// the account except the one used for this request. It returns the new
// recovery code; the previous one stops working.
//
// A TOTP-enrolled account must also present a current code: the new recovery
// code can reset the password and clear TOTP, so without it the first factor
// alone could remove the second (as on RegenerateRecoveryCode). No configured
// TOTP verifier fails closed.
//
// currentSessionTokenHash is the SHA256(token) of the caller's bearer token;
// it is preserved while every other session for the account is deleted. This
// mirrors ovumcy-web's "revoke all sessions except current" invariant on
// password change.
func (s *AuthService) ChangePassword(
	ctx context.Context,
	accountID string,
	currentSessionTokenHash string,
	currentPassword string,
	newPassword string,
	totpCode string,
) (string, error) {
	stepUp := StepUp{SessionTokenHash: currentSessionTokenHash, CurrentPassword: currentPassword, TOTPCode: totpCode}
	return s.changePassword(ctx, accountID, stepUp, func(account models.Account) (string, error) {
		if err := stepUp.check(opaque.ChangePassword, account); err != nil {
			return "", err
		}

		if currentPassword == newPassword {
			return "", ErrNewPasswordMustDiffer
		}

		if err := security.ValidatePasswordForLogin(newPassword, account.Login); err != nil {
			return "", ErrWeakNewPassword
		}

		newHash, err := s.hashPassword(newPassword)
		if errors.Is(err, security.ErrWeakPassword) {
			return "", ErrWeakNewPassword // codecov:ignore -- the rules above are a superset of what HashPassword refuses as weak.
		}
		return newHash, err
	})
}

// ChangePasswordWithRecord is ChangePassword for an account that signs in with
// OPAQUE: stepUp carries a proof, and record is the one the app made from the
// answer that came with it. The rules for a password are the app's to check.
func (s *AuthService) ChangePasswordWithRecord(ctx context.Context, accountID string, stepUp StepUp, record string) (string, error) {
	return s.changePassword(ctx, accountID, stepUp, func(account models.Account) (string, error) {
		if stepUp.Proof == nil {
			return "", ErrProofMalformed
		}
		proof, err := proveFor(opaque.ChangePassword, stepUp.Proof, account)
		if err != nil {
			return "", err
		}
		return proof.NewStored(record)
	})
}

// changePassword is the part of a password change that both credentials share.
// newCredential checks the present password of the account, or the proof of it,
// and returns what takes its place.
func (s *AuthService) changePassword(
	ctx context.Context,
	accountID string,
	stepUp StepUp,
	newCredential func(account models.Account) (string, error),
) (string, error) {
	account, err := s.store.FindAccountByID(ctx, accountID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return "", ErrUnauthorized
		}
		return "", err
	}

	newHash, err := newCredential(account)
	if err != nil {
		return "", err
	}

	// After the new password is validated, so a rejected password does not
	// spend the code's step.
	if account.TOTPEnabled {
		if s.totpChallenges == nil {
			return "", ErrTOTPNotConfigured
		}
		if err := s.totpChallenges.VerifyAccountCode(ctx, account, stepUp.TOTPCode); err != nil {
			return "", err
		}
	}

	plainRecovery, recoveryHash, err := security.NewRecoveryCode()
	if err != nil {
		return "", err // codecov:ignore -- crypto-primitive error that cannot occur in practice (see internal/security/password.go's own codecov:ignore annotation on NewRecoveryCode's internal rand.Read).
	}

	// One transaction: the password and recovery hashes move only while both
	// are still the ones read above and the caller's session still exists, and
	// the challenges, other sessions and reset tokens go with them or not at
	// all. A reset, another change, a regeneration or a TOTP enable landing
	// during bcrypt wins (StepUp.stale: the verification is out of date); a
	// revoked session or deleted account answers ErrUnauthorized.
	change := func(verifiedHash string) error {
		return s.store.ChangeAccountPassword(
			ctx,
			accountID,
			verifiedHash,
			account.RecoveryCodeHash,
			newHash,
			recoveryHash,
			stepUp.SessionTokenHash,
		)
	}
	err = change(account.PasswordHash)
	if errors.Is(err, db.ErrConflict) && stepUp.Proof == nil {
		// A sign-in's rehash moves the hash without changing the password, so
		// a miss on a hash the password still matches is retried once. A moved
		// recovery code misses again. Nothing rehashes a registration record.
		current, findErr := s.store.FindAccountByID(ctx, accountID)
		switch {
		case findErr != nil:
			err = findErr // codecov:ignore -- the transaction above just read the same row; a failure isolated to this read needs a delete in between or a fake driver (as in disableConflict).
		case security.ComparePasswordHash(current.PasswordHash, stepUp.CurrentPassword) == nil:
			err = change(current.PasswordHash)
		}
	}
	switch {
	case err == nil:
		return plainRecovery, nil
	case errors.Is(err, db.ErrConflict):
		return "", stepUp.stale()
	case errors.Is(err, db.ErrNotFound):
		return "", ErrUnauthorized
	}
	return "", err
}

// ForgotPassword verifies an account-level recovery code and issues a
// short-lived reset token. The recovery code is single-use semantically: a
// successful ResetPassword call rotates it to a fresh code.
//
// Errors are deliberately generic (`ErrInvalidRecoveryCredentials`) for
// unknown login, wrong recovery code, and accounts created before recovery
// codes existed (empty stored hash). This keeps the surface enumeration-safe.
func (s *AuthService) ForgotPassword(
	ctx context.Context,
	login string,
	recoveryCode string,
) (ForgotPasswordResult, error) {
	normalizedLogin := security.NormalizeLogin(login)
	normalizedCode := security.NormalizeRecoveryCode(recoveryCode)

	account, err := s.store.FindAccountByLogin(ctx, normalizedLogin)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			// Equalize timing so an attacker cannot tell an unknown login
			// apart from a wrong recovery code by measuring response latency.
			equalizePasswordTiming(normalizedCode)
			return ForgotPasswordResult{}, ErrInvalidRecoveryCredentials
		}
		return ForgotPasswordResult{}, err
	}

	// A held reset whose delay has passed is completed first, so the code is
	// judged against the one the account holds from that moment.
	account, err = s.completeDuePendingReset(ctx, account)
	if err != nil {
		return ForgotPasswordResult{}, err
	}

	if account.RecoveryCodeHash == "" {
		// Pre-migration accounts have no recovery code set. Burn the same
		// bcrypt cost so the surface stays indistinguishable from "wrong
		// recovery code on an account that does have one".
		equalizePasswordTiming(normalizedCode)
		return ForgotPasswordResult{}, ErrInvalidRecoveryCredentials
	}

	if err := security.CompareRecoveryCodeHash(account.RecoveryCodeHash, normalizedCode); err != nil {
		return ForgotPasswordResult{}, ErrInvalidRecoveryCredentials
	}

	plainToken, tokenHash, err := security.NewOpaqueToken()
	if err != nil {
		return ForgotPasswordResult{}, err // codecov:ignore -- crypto-primitive error that cannot occur in practice (see internal/security/token.go's own codecov:ignore annotation on NewOpaqueToken's internal rand.Read).
	}

	now := s.now().UTC()
	expiresAt := now.Add(PasswordResetTokenTTL)
	if err := s.store.UpsertPasswordResetToken(ctx, models.PasswordResetToken{
		AccountID: account.ID,
		TokenHash: tokenHash,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}, account.RecoveryCodeHash); err != nil {
		// codecov:ignore:start -- TOCTOU: the code was rotated (or the account
		// deleted) between the compare above and this write; the store-level
		// guard is pinned by TestUpsertPasswordResetTokenRequiresVerifiedRecoveryHash.
		if errors.Is(err, db.ErrNotFound) {
			return ForgotPasswordResult{}, ErrInvalidRecoveryCredentials
		}
		// codecov:ignore:end
		return ForgotPasswordResult{}, err
	}

	return ForgotPasswordResult{
		ResetToken:                    plainToken,
		ResetTokenExpiresAt:           expiresAt,
		AccountID:                     account.ID,
		TOTPRequiredForImmediateReset: account.TOTPEnabled,
	}, nil
}

// ResetPassword is ResetPasswordWithTOTP without a TOTP code.
func (s *AuthService) ResetPassword(
	ctx context.Context,
	resetToken string,
	newPassword string,
) (PasswordResetResult, error) {
	return s.ResetPasswordWithTOTP(ctx, resetToken, newPassword, "")
}

// ResetPasswordWithTOTP consumes a reset token and rotates both password and
// recovery code; the new recovery code is returned in plaintext.
//
// An account without TOTP resets at once: the token is claimed, every session,
// TOTP challenge and reset token of the account is deleted, all in one
// transaction, so a failure changes nothing. A TOTP-enrolled account that
// presents a current code also resets at once and keeps TOTP enabled; a wrong
// or replayed code is refused with the token unspent (reset budget,
// totpPurposeReset), and no TOTP verifier fails closed. A TOTP-enrolled account
// that presents no code is not changed now: the recovery code alone must not
// remove the second factor, so the token is claimed and the new credentials
// are held (Store.HoldPasswordReset) until the configured delay has passed.
// The owner can cancel from any signed-in device meanwhile, any credential
// change voids it, and completion clears TOTP and revokes every session.
func (s *AuthService) ResetPasswordWithTOTP(
	ctx context.Context,
	resetToken string,
	newPassword string,
	totpCode string,
) (PasswordResetResult, error) {
	if strings.TrimSpace(resetToken) == "" {
		return PasswordResetResult{}, ErrInvalidResetToken
	}

	// Validate before consuming: a rejected password must leave the
	// single-use token usable for a corrected retry.
	if err := security.ValidatePassword(newPassword); err != nil {
		return PasswordResetResult{}, ErrWeakNewPassword
	}

	account, err := s.ResetTokenAccount(ctx, resetToken)
	if err != nil {
		return PasswordResetResult{}, err
	}
	return s.resetPassword(ctx, resetToken, account, totpCode, func() (string, error) {
		return security.HashPassword(newPassword)
	})
}

// ResetPasswordWithRecord is ResetPasswordWithTOTP with a registration record
// in the place of the new password, made from the answer of StartResetRecord to
// the same reset token. A held reset holds the record. The record is checked
// before the code, so that a bad one spends neither the code nor the token.
func (s *AuthService) ResetPasswordWithRecord(ctx context.Context, resetToken, ticket, record, totpCode string) (PasswordResetResult, error) {
	account, err := s.ResetTokenAccount(ctx, resetToken)
	if err != nil {
		return PasswordResetResult{}, err
	}
	credential, err := s.opaque.FinishRecord(opaque.Reset, account.Login, resetToken, ticket, record)
	if err != nil {
		return PasswordResetResult{}, err
	}
	return s.resetPassword(ctx, resetToken, account, totpCode, func() (string, error) { return credential, nil })
}

// ResetTokenAccount is the account of a reset token that is neither unknown,
// consumed nor expired: a read-only check, so that a dead token costs no bcrypt.
// The input is the bearer token alone, never a login, so the answer reveals
// nothing about which logins exist; the claim in the reset write still decides.
func (s *AuthService) ResetTokenAccount(ctx context.Context, resetToken string) (models.Account, error) {
	accountID, err := s.store.ResetTokenAccountID(ctx, security.HashToken(resetToken), s.now().UTC())
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return models.Account{}, ErrInvalidResetToken
		}
		return models.Account{}, err
	}
	account, err := s.store.FindAccountByID(ctx, accountID)
	if errors.Is(err, db.ErrNotFound) {
		return models.Account{}, ErrInvalidResetToken // codecov:ignore -- the token row cascades with its account, so this needs an erase between two reads.
	}
	return account, err
}

// resetPassword is the part of a reset that both credentials share. The TOTP
// state of account picks the branch: every TOTP enable or disable deletes the
// account's reset tokens in its own transaction, so a branch taken on a state
// that has since changed meets a dead token at the claim.
func (s *AuthService) resetPassword(
	ctx context.Context,
	resetToken string,
	account models.Account,
	totpCode string,
	newCredential func() (string, error),
) (PasswordResetResult, error) {
	tokenHash := security.HashToken(resetToken)
	holdForDelay := account.TOTPEnabled && strings.TrimSpace(totpCode) == ""
	if account.TOTPEnabled && !holdForDelay {
		if s.totpChallenges == nil {
			return PasswordResetResult{}, ErrTOTPNotConfigured
		}
		if err := s.totpChallenges.VerifyAccountCodeForReset(ctx, account, totpCode); err != nil {
			// The account is named for the security event only: the caller
			// already proved the recovery code, and the field is never sent.
			return PasswordResetResult{AccountID: account.ID}, err
		}
	}

	// Hashed before the transaction so no write lock is held across bcrypt.
	newPasswordHash, err := newCredential()
	if err != nil {
		return PasswordResetResult{}, err // codecov:ignore -- the new password already passed ValidatePassword, and HashPassword cannot fail on validated input (see its own codecov:ignore on the bcrypt error); a record is made before.
	}

	plainRecovery, recoveryHash, err := security.NewRecoveryCode()
	if err != nil {
		return PasswordResetResult{}, err // codecov:ignore -- crypto-primitive error that cannot occur in practice (see internal/security/password.go's own codecov:ignore annotation on NewRecoveryCode's internal rand.Read).
	}

	now := s.now().UTC()
	if holdForDelay {
		effectiveAt := now.Add(s.passwordResetTOTPDelay())
		if err := s.store.HoldPasswordReset(ctx, tokenHash, now, account.ID, newPasswordHash, recoveryHash, effectiveAt); err != nil {
			if errors.Is(err, db.ErrNotFound) || errors.Is(err, db.ErrConflict) {
				return PasswordResetResult{}, ErrInvalidResetToken
			}
			return PasswordResetResult{}, err
		}
		return PasswordResetResult{
			AccountID:    account.ID,
			RecoveryCode: plainRecovery,
			ResetState:   PasswordResetStatePending,
			EffectiveAt:  &effectiveAt,
		}, nil
	}

	reset := s.store.ResetAccountCredentials
	if account.TOTPEnabled {
		// The code proved the second factor, so nothing is removed.
		reset = s.store.ResetAccountCredentialsKeepingTOTP
	}
	resetAccountID, err := reset(ctx, tokenHash, now, newPasswordHash, recoveryHash)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return PasswordResetResult{}, ErrInvalidResetToken
		}
		return PasswordResetResult{}, err
	}

	return PasswordResetResult{
		RecoveryCode: plainRecovery,
		ResetState:   PasswordResetStateCompleted,
		AccountID:    resetAccountID,
	}, nil
}

// RegenerateRecoveryCode rotates the account-level recovery code. The owner
// must re-confirm their current password; this guards against accidental or
// hijacked rotations that would silently lock the legitimate owner out of the
// recovery surface. Pending reset tokens are deleted: one issued against the
// old code would otherwise outlive the rotation for its whole TTL. Every
// session ends too, the caller's included: the returned code is the last
// answer that session gets.
//
// A TOTP-enrolled account must also present a current code: a reset with the
// new recovery code clears TOTP, so without it the first factor alone could
// remove the second. No configured TOTP verifier fails closed.
func (s *AuthService) RegenerateRecoveryCode(
	ctx context.Context,
	accountID string,
	stepUp StepUp,
	totpCode string,
) (string, error) {
	account, err := s.store.FindAccountByID(ctx, accountID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return "", ErrUnauthorized
		}
		return "", err
	}

	if err := stepUp.check(opaque.RecoveryCode, account); err != nil {
		return "", err
	}

	if account.TOTPEnabled {
		if s.totpChallenges == nil {
			return "", ErrTOTPNotConfigured
		}
		if err := s.totpChallenges.VerifyAccountCode(ctx, account, totpCode); err != nil {
			return "", err
		}
	}

	plainRecovery, recoveryHash, err := security.NewRecoveryCode()
	if err != nil {
		return "", err // codecov:ignore -- crypto-primitive error that cannot occur in practice (see internal/security/password.go's own codecov:ignore annotation on NewRecoveryCode's internal rand.Read).
	}

	// ErrSessionRevoked: the caller's session was revoked while the body was
	// in flight. ErrConflict and ErrPasswordChanged: the session is live, but
	// the code or the password hash changed since the read above — a
	// concurrent regeneration, a sign-in's rehash, or a credential change by
	// this same session.
	err = s.store.UpdateAccountRecoveryCodeHash(
		ctx, accountID, stepUp.SessionTokenHash, account.RecoveryCodeHash, account.PasswordHash, recoveryHash,
	)
	switch {
	case err == nil:
		return plainRecovery, nil
	case errors.Is(err, db.ErrSessionRevoked):
		return "", ErrUnauthorized
	case errors.Is(err, db.ErrPasswordChanged) && stepUp.Proof != nil:
		return "", ErrProofExpired
	case errors.Is(err, db.ErrConflict), errors.Is(err, db.ErrPasswordChanged):
		return "", ErrRecoveryCodeChanged
	// codecov:ignore:start -- the branches below need the account row or the
	// accounts table to fail specifically for THIS write, after the
	// FindAccountByID lookup above has already succeeded against the same
	// table within this one synchronous call: ErrNotFound is a TOCTOU (same
	// class as the managed_bridge_service.go precedents) and the generic case
	// needs a fake driver (same same-table-multi-step limitation as the
	// RowsAffected/COMMIT deviations in internal/db/fault_injection_test.go).
	case errors.Is(err, db.ErrNotFound):
		return "", ErrUnauthorized
	}
	return "", err
	// codecov:ignore:end
}

// RevokedSession describes the session a sign-out ended, for the security log.
type RevokedSession struct {
	AccountID string
	// DeadState is "expired" or "idle" when the session was already past that
	// bound and signed nobody in; empty for a live one.
	DeadState string
}

// RevokeSession deletes the session sessionToken names, a dead one included.
func (s *AuthService) RevokeSession(ctx context.Context, sessionToken string) (RevokedSession, error) {
	if sessionToken == "" {
		return RevokedSession{}, ErrUnauthorized
	}

	session, err := s.store.DeleteSessionByTokenHash(ctx, security.HashToken(sessionToken))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return RevokedSession{}, ErrUnauthorized
		}
		return RevokedSession{}, err
	}

	revoked := RevokedSession{AccountID: session.AccountID}
	now := s.now().UTC()
	switch {
	case !session.ExpiresAt.After(now):
		revoked.DeadState = "expired"
	case sessionIdle(session, s.store.SessionIdleTTL(), now):
		revoked.DeadState = "idle"
	}
	return revoked, nil
}

// DeleteAccount permanently erases every row this server holds for
// accountID: the account row, its sessions, its devices, its encrypted sync
// blob, its wrapped recovery-key package, any pending password reset token,
// and any pending TOTP login challenge — after the step-up re-authentication
// (verifyStepUp), in a single transaction that also re-checks the verified
// state (db.Store.DeleteAccountForSession), so a partial failure never leaves
// the account half-erased and a password change, a TOTP enrollment or a
// session revocation landing during the bcrypt compare stops the erase.
//
// accountID must come from the caller's own authenticated session
// (models.Account.ID from AuthService.Authenticate), never from a
// client-supplied identifier, so one account can never erase another's data.
//
// Idempotent: an account already gone is a no-op success, since the end state
// the caller wants ("this account's data does not exist on the server") is
// already true.
//
// A TOTP-enrolled account must also present a current code, so a session and
// password holder alone cannot erase the account. No configured TOTP verifier
// fails closed.
//
// A managed account has no password to re-check, so its session alone cannot
// erase it (ErrManagedAccountDeleteViaBridge); it is erased only through the
// bridge purge, after ovumcy-managed's own re-authentication.
func (s *AuthService) DeleteAccount(ctx context.Context, accountID string, stepUp StepUp) error {
	account, err := verifyStepUp(ctx, s.store, accountID, opaque.DeleteAccount, stepUp)
	if errors.Is(err, ErrManagedStepUp) {
		return ErrManagedAccountDeleteViaBridge
	}
	if err == nil {
		err = verifyStepUpCode(ctx, s.totpChallenges, account, stepUp.TOTPCode)
	}
	if err == nil {
		err = s.store.DeleteAccountForSession(ctx, accountID, account.PasswordHash, account.TOTPEnabled, stepUp.SessionTokenHash)
	}
	// The account gone at the read (ErrUnauthorized) or at the write
	// (db.ErrNotFound) is the end state the caller asked for.
	if errors.Is(err, ErrUnauthorized) || errors.Is(err, db.ErrNotFound) {
		return nil
	}
	return stepUp.writeError(err)
}

// createSessionForUnlapsedManagedAccount mints the managed-bridge session in
// the same statement that checks the account is still unlapsed, so a lapse
// racing the mint either refuses it (ErrManagedAccountLapsed) or revokes the
// session it produced. An authorizedAt not later than the account's newest
// stamped revoke refuses it (ErrManagedAuthorizationRevoked); the store skips
// that check for nil, so the only caller, the bridge mint, refuses nil first.
// input is already normalized; its fingerprint is bound to the minted session.
func (s *AuthService) createSessionForUnlapsedManagedAccount(ctx context.Context, input ManagedMintInput) (ManagedSession, error) {
	session, result, err := s.newSession(input.AccountID, s.now().UTC())
	if err != nil {
		return ManagedSession{}, err // codecov:ignore -- newSession fails only on a crypto-primitive error that cannot occur in practice (see its own codecov:ignore annotations).
	}
	if input.ExpectedFingerprint != nil {
		session.ExpectedPhraseFingerprintHex = *input.ExpectedFingerprint
	}
	state, err := s.store.CreateSessionForUnlapsedManagedAccount(ctx, db.ManagedMint{
		Session:       session,
		MaxSessions:   s.maxSessions,
		AuthorizedAt:  input.AuthorizedAt,
		StateWrites:   input.StatePermissions,
		ExpectedEntry: input.ExpectedEntry,
	})
	if err != nil {
		if errors.Is(err, db.ErrManagedAuthorizationRevoked) {
			return ManagedSession{}, ErrManagedAuthorizationRevoked
		}
		if errors.Is(err, db.ErrNotFound) {
			return ManagedSession{}, ErrManagedAccountLapsed
		}
		return ManagedSession{}, err
	}
	result.PhraseFingerprintHex = state.PhraseFingerprintHex
	return ManagedSession{AuthResult: result, State: state}, nil
}

// createSessionForVerifiedPassword mints the session only while the stored
// password hash is still verifiedHash and TOTP is still off; otherwise
// errLoginStateMoved.
func (s *AuthService) createSessionForVerifiedPassword(
	ctx context.Context,
	accountID string,
	verifiedHash string,
) (AuthResult, error) {
	refund, ok := s.chargeSessionIssueBudget(accountID)
	if !ok {
		return AuthResult{}, ErrInvalidCredentials
	}
	session, result, err := s.newSession(accountID, s.now().UTC())
	if err != nil {
		refund()                 // codecov:ignore -- newSession's crypto-primitive failure, see below.
		return AuthResult{}, err // codecov:ignore -- newSession fails only on a crypto-primitive error that cannot occur in practice (see its own codecov:ignore annotations).
	}
	if err := s.store.CreateSessionForVerifiedPassword(ctx, session, verifiedHash, s.maxSessions); err != nil {
		refund()
		if errors.Is(err, db.ErrNotFound) {
			return AuthResult{}, errLoginStateMoved
		}
		return AuthResult{}, err
	}
	return result, nil
}

// createSessionConsumingChallenge mints the session in the same transaction
// that consumes the TOTP login challenge; a challenge already consumed (a
// concurrent verify, or a password change/reset) answers
// ErrTOTPChallengeInvalid.
func (s *AuthService) createSessionConsumingChallenge(
	ctx context.Context,
	accountID string,
	challengeIDHash string,
) (AuthResult, error) {
	refund, ok := s.chargeSessionIssueBudget(accountID)
	if !ok {
		return AuthResult{}, ErrTOTPInvalidCode
	}
	session, result, err := s.newSession(accountID, s.now().UTC())
	if err != nil {
		refund()                 // codecov:ignore -- newSession's crypto-primitive failure, see below.
		return AuthResult{}, err // codecov:ignore -- newSession fails only on a crypto-primitive error that cannot occur in practice (see its own codecov:ignore annotations).
	}
	if err := s.store.ConsumeTOTPChallengeAndCreateSession(ctx, challengeIDHash, session, s.maxSessions, maxTOTPChallengeFailedAttempts); err != nil {
		refund()
		if errors.Is(err, db.ErrNotFound) {
			return AuthResult{}, ErrTOTPChallengeInvalid
		}
		return AuthResult{}, err
	}
	return result, nil
}

func (s *AuthService) newSession(accountID string, now time.Time) (models.Session, AuthResult, error) {
	sessionID, err := security.NewIdentifier()
	if err != nil {
		return models.Session{}, AuthResult{}, err // codecov:ignore -- crypto-primitive error that cannot occur in practice (see internal/security/token.go's own codecov:ignore annotation on NewIdentifier's internal rand.Read).
	}

	plainToken, tokenHash, err := security.NewOpaqueToken()
	if err != nil {
		return models.Session{}, AuthResult{}, err // codecov:ignore -- crypto-primitive error that cannot occur in practice (see internal/security/token.go's own codecov:ignore annotation on NewOpaqueToken's internal rand.Read).
	}

	expiresAt := now.Add(s.sessionTTL)
	session := models.Session{
		ID:         sessionID,
		AccountID:  accountID,
		TokenHash:  tokenHash,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  expiresAt,
	}
	return session, AuthResult{
		AccountID:        accountID,
		SessionToken:     plainToken,
		SessionExpiresAt: expiresAt,
	}, nil
}
