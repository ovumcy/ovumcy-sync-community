package security

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

var ErrWeakPassword = errors.New("weak_password")

// PasswordHashCost is the bcrypt cost for every hash this server generates:
// account passwords (HashPassword) and recovery codes (NewRecoveryCode).
//
// CWE-208 coupling: the login/forgot-password timing equalizer in
// internal/services burns bcrypt work against a fixed placeholder hash whose
// embedded cost MUST equal this constant. If real hashes and the placeholder
// ever diverge in cost, an early return on an unknown login performs a
// measurably different amount of work than a real wrong-credential compare,
// and login enumeration by timing becomes possible again. Move this constant
// and the placeholder together — a test pins the parity
// (TestPasswordTimingEqualizationHashCostMatchesPasswordHashCost).
const PasswordHashCost = 12

// hashCost is the cost every hash this package generates is made at, and the
// bar PasswordHashNeedsRehash measures a stored hash against. It equals
// PasswordHashCost in every process except a test binary that called
// SetHashCostForTests.
var hashCost = PasswordHashCost

// SetHashCostForTests lowers (or restores) the bcrypt cost of every hash
// this package generates, so a suite that registers hundreds of accounts does
// not spend minutes in bcrypt. It is called only from test code, before the
// tests it serves start and never concurrently with hashing; the returned
// function restores the previous cost. The production placeholder cost in
// internal/services is separate and stays pinned to PasswordHashCost.
// TestSetHashCostForTestsHasNoProductionCaller keeps every non-test file from
// calling it.
func SetHashCostForTests(cost int) (restore func()) {
	previous := hashCost
	hashCost = cost
	return func() { hashCost = previous }
}

func NormalizeLogin(login string) string {
	return strings.ToLower(strings.TrimSpace(login))
}

// reservedManagedLoginPrefix is the login namespace the managed-cloud bridge
// uses when it provisions bridged accounts (login = "managed:" + accountID, see
// managed_bridge_service.go). Public self-hosted registration must not be able
// to claim a login in this namespace, or a self-hosted user could squat a
// managed account's login and permanently block the bridge from provisioning
// that account (the bridge's upsert would collide on the login UNIQUE index).
const reservedManagedLoginPrefix = "managed:"

// MaxLoginBytes caps a registered login at the longest valid email address.
// Login and forgot-password do not re-check it, so an account registered
// before the cap keeps working.
const MaxLoginBytes = 254

func ValidateLogin(login string) bool {
	normalized := NormalizeLogin(login)
	if len(normalized) < 3 || len(normalized) > MaxLoginBytes {
		return false
	}
	if strings.HasPrefix(normalized, reservedManagedLoginPrefix) {
		return false
	}
	return true
}

// MaxPasswordBytes is bcrypt's hard input ceiling: GenerateFromPassword
// refuses anything longer with ErrPasswordTooLong. Checking it up front turns
// an over-long password into the ordinary weak-password rejection instead of
// a 500, and lets ResetPassword refuse it before spending the reset token.
const MaxPasswordBytes = 72

// ValidatePassword enforces the strength rule: at least 12 Unicode runes after
// trimming whitespace (runes, not bytes, matching ovumcy-managed's
// HashPassword so the same password is never accepted by one backend and
// rejected by the other) and at most MaxPasswordBytes bytes untrimmed — the
// bytes bcrypt actually hashes.
func ValidatePassword(password string) error {
	if utf8.RuneCountInString(strings.TrimSpace(password)) < 12 || len(password) > MaxPasswordBytes {
		return ErrWeakPassword
	}
	return nil
}

// HashPassword validates password (ValidatePassword) before returning its
// bcrypt hash.
func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), hashCost)
	if err != nil {
		return "", err // codecov:ignore -- ValidatePassword above rejects input over bcrypt's 72-byte ceiling and PasswordHashCost is a fixed valid cost; bcrypt cannot fail on validated input.
	}

	return string(hash), nil
}

// HashPasswordForRehash bcrypt-hashes a password the caller has just verified
// against its stored hash, at the cost PasswordHashNeedsRehash measures
// against (PasswordHashCost outside a test binary), without the strength
// policy. Only the transparent login-time cost upgrade uses it: a legacy
// account whose password predates the length rule (or is a short multi-byte
// one) must still reach the current cost, or it stays timing-distinguishable
// from the equalization placeholder. Every new password goes through
// HashPassword.
func HashPasswordForRehash(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), hashCost)
	if err != nil {
		// bcrypt verifies only the first 72 bytes, so a longer password can
		// match a 72-byte one and land here; that login skips the upgrade.
		return "", err
	}
	return string(hash), nil
}

// IsReservedManagedLogin reports whether a login falls in the reserved
// "managed:" namespace after normalization.
func IsReservedManagedLogin(login string) bool {
	return strings.HasPrefix(NormalizeLogin(login), reservedManagedLoginPrefix)
}

func ComparePasswordHash(hash string, password string) error {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
}

// PasswordHashNeedsRehash reports whether a stored bcrypt hash was generated
// at a lower cost than PasswordHashCost and should be transparently upgraded
// after its next successful verification. An unparseable hash returns false:
// the caller has already verified the credential against the stored hash, so
// a hash whose cost cannot even be read is left to the compare path to
// surface — it is never rewritten blindly.
func PasswordHashNeedsRehash(hash string) bool {
	cost, err := bcrypt.Cost([]byte(hash))
	return err == nil && cost < hashCost
}

// NewRecoveryCode generates a fresh account-level recovery code and returns
// the plaintext value together with its bcrypt hash. The plaintext value is
// what the operator hands to the owner; only the hash is ever stored.
//
// The recovery code is 32 lowercase hex characters (128 bits of entropy)
// without separators, deliberately the same shape as `HashToken` output so
// clients can treat it as an opaque token.
func NewRecoveryCode() (plain string, hash string, err error) {
	raw := make([]byte, 16)
	if _, err = rand.Read(raw); err != nil {
		return "", "", err // codecov:ignore -- crypto/rand.Read failing is not deterministically injectable in-process without swapping the package-level Reader, a global-state hack that would risk polluting concurrent tests; a crypto-primitive error that cannot occur in practice.
	}

	plain = hex.EncodeToString(raw)
	bcryptHash, err := bcrypt.GenerateFromPassword([]byte(plain), hashCost)
	if err != nil {
		return "", "", err // codecov:ignore -- unlike HashPassword's caller-controlled input, plain is always exactly 32 hex chars (16 bytes hex-encoded), far under bcrypt's 72-byte ErrPasswordTooLong ceiling, and PasswordHashCost is a fixed valid cost; bcrypt cannot fail on this fixed-shape input.
	}
	return plain, string(bcryptHash), nil
}

// CompareRecoveryCodeHash returns nil when plain matches the stored bcrypt
// hash. An empty stored hash always fails — accounts created before recovery
// codes existed cannot use the forgot-password flow until they regenerate.
func CompareRecoveryCodeHash(hash string, plain string) error {
	if strings.TrimSpace(hash) == "" {
		return bcrypt.ErrMismatchedHashAndPassword
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain))
}

// NormalizeRecoveryCode strips whitespace and lower-cases the input so
// operator-shown codes survive copy/paste irregularities. The hash is built
// over the normalized form so both ends compare deterministically.
func NormalizeRecoveryCode(code string) string {
	return strings.ToLower(strings.TrimSpace(code))
}
