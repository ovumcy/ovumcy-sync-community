package security

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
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

// MaxPasswordBytes caps an accepted password's size in bytes. bcrypt itself
// reads only the first bcryptInputBytes bytes, so a longer password is
// pre-hashed (see prehashMarker) rather than refused; the cap only bounds the
// work an over-long request can ask for, and turns an over-long password into
// the ordinary weak-password rejection. ResetPassword checks it before
// spending the reset token.
const MaxPasswordBytes = 1024

// bcryptInputBytes is how much of its input bcrypt actually hashes.
const bcryptInputBytes = 72

// prehashMarker prefixes the stored hash of a password longer than
// bcryptInputBytes: the marker, then the bcrypt hash of the base64 SHA-256 of
// the password. A plain bcrypt hash always starts with "$2", so the marker is
// unambiguous, and the hash of a password of at most bcryptInputBytes bytes
// stays plain bcrypt.
const prehashMarker = "$ovumcy-sha256$"

//go:embed common_passwords.txt
var commonPasswordsRaw string

var (
	commonPasswordsOnce sync.Once
	commonPasswords     map[string]struct{}
)

// productTerms are context words no password may contain.
var productTerms = []string{"ovumcy"}

// minLoginContextBytes is the shortest login a password is checked against
// for containing it.
const minLoginContextBytes = 4

func commonPasswordSet() map[string]struct{} {
	commonPasswordsOnce.Do(func() {
		lines := strings.Split(commonPasswordsRaw, "\n")
		commonPasswords = make(map[string]struct{}, len(lines))
		for _, line := range lines {
			if line = strings.TrimSpace(line); line != "" {
				commonPasswords[line] = struct{}{}
			}
		}
	})
	return commonPasswords
}

// ValidatePassword enforces the strength rule: at least 12 Unicode runes after
// trimming whitespace (runes, not bytes, the same minimum ovumcy-managed's
// HashPassword counts; the byte cap and the list below are this server's
// own), at most MaxPasswordBytes bytes untrimmed, not on the
// embedded common-password list and not containing a product term.
func ValidatePassword(password string) error {
	trimmed := strings.TrimSpace(password)
	if utf8.RuneCountInString(trimmed) < 12 || len(password) > MaxPasswordBytes {
		return ErrWeakPassword
	}
	folded := strings.ToLower(trimmed)
	if _, common := commonPasswordSet()[folded]; common {
		return ErrWeakPassword
	}
	for _, term := range productTerms {
		if strings.Contains(folded, term) {
			return ErrWeakPassword
		}
	}
	return nil
}

// ValidatePasswordForLogin is ValidatePassword plus the context rule: a
// password containing the account's login (case-insensitive, login of at least
// minLoginContextBytes bytes) is weak. Only passwords being set go through it,
// never a login attempt.
func ValidatePasswordForLogin(password string, login string) error {
	if err := ValidatePassword(password); err != nil {
		return err
	}
	normalized := NormalizeLogin(login)
	if len(normalized) >= minLoginContextBytes && strings.Contains(strings.ToLower(password), normalized) {
		return ErrWeakPassword
	}
	return nil
}

// generatePasswordHash hashes without the strength policy: plain bcrypt up to
// bcryptInputBytes, the marked pre-hash form beyond it.
func generatePasswordHash(password string) (string, error) {
	if len(password) <= bcryptInputBytes {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), hashCost)
		return string(hash), err
	}
	hash, err := bcrypt.GenerateFromPassword(prehashInput(password), hashCost)
	if err != nil {
		return "", err // codecov:ignore -- the pre-hash input is a fixed 44 bytes and hashCost a valid cost; bcrypt cannot fail on it.
	}
	return prehashMarker + string(hash), nil
}

// prehashInput is the base64 SHA-256 of password (44 bytes, inside bcrypt's
// input), the value bcrypt hashes for a password longer than bcryptInputBytes.
func prehashInput(password string) []byte {
	sum := sha256.Sum256([]byte(password))
	return []byte(base64.StdEncoding.EncodeToString(sum[:]))
}

// HashPassword validates password (ValidatePassword) before returning its
// hash.
func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}

	hash, err := generatePasswordHash(password)
	if err != nil {
		return "", err // codecov:ignore -- ValidatePassword above bounds the input and PasswordHashCost is a fixed valid cost; hashing cannot fail on validated input.
	}

	return hash, nil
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
	return generatePasswordHash(password)
}

// IsReservedManagedLogin reports whether a login falls in the reserved
// "managed:" namespace after normalization.
func IsReservedManagedLogin(login string) bool {
	return strings.HasPrefix(NormalizeLogin(login), reservedManagedLoginPrefix)
}

// ComparePasswordHash verifies password against a stored hash exactly as
// received. A marked hash is compared against the pre-hash of the whole
// password. A plain bcrypt hash covers at most bcryptInputBytes bytes, so a
// longer input is a mismatch — bcrypt would otherwise match it on its prefix
// alone — after the same bcrypt work a real compare spends.
func ComparePasswordHash(hash string, password string) error {
	if rest, marked := strings.CutPrefix(hash, prehashMarker); marked {
		return bcrypt.CompareHashAndPassword([]byte(rest), prehashInput(password))
	}
	if len(password) > bcryptInputBytes {
		_ = bcrypt.CompareHashAndPassword([]byte(hash), []byte(password[:bcryptInputBytes]))
		return bcrypt.ErrMismatchedHashAndPassword
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
}

// PasswordHashNeedsRehash reports whether a stored bcrypt hash was generated
// at a lower cost than PasswordHashCost and should be transparently upgraded
// after its next successful verification. An unparseable hash returns false:
// the caller has already verified the credential against the stored hash, so
// a hash whose cost cannot even be read is left to the compare path to
// surface — it is never rewritten blindly.
func PasswordHashNeedsRehash(hash string) bool {
	cost, err := bcrypt.Cost([]byte(strings.TrimPrefix(hash, prehashMarker)))
	return err == nil && cost < hashCost
}

// IsPasswordHash reports whether stored is a hash ComparePasswordHash can
// compare a password with. An OPAQUE registration record in the same column is
// not one.
func IsPasswordHash(stored string) bool {
	_, err := bcrypt.Cost([]byte(strings.TrimPrefix(stored, prehashMarker)))
	return err == nil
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
