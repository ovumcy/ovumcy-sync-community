package security

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

// The embedded list is the policy's data: big enough to matter, and in the
// exact shape ValidatePassword looks up (lowercase, trimmed, 12+ runes).
func TestCommonPasswordListShape(t *testing.T) {
	set := commonPasswordSet()
	if len(set) < 3000 {
		t.Fatalf("common-password list has %d entries, want at least 3000", len(set))
	}
	for entry := range set {
		if utf8.RuneCountInString(entry) < 12 {
			t.Fatalf("entry %q is shorter than the 12-rune minimum", entry)
		}
		if entry != strings.ToLower(strings.TrimSpace(entry)) {
			t.Fatalf("entry %q is not normalized", entry)
		}
	}
}

// Every entry of the list is refused, whatever its case or outer spacing.
func TestValidatePasswordRefusesEveryCommonPassword(t *testing.T) {
	for entry := range commonPasswordSet() {
		for _, variant := range []string{entry, strings.ToUpper(entry), "  " + entry + " "} {
			if err := ValidatePassword(variant); !errors.Is(err, ErrWeakPassword) {
				t.Fatalf("%q: want ErrWeakPassword, got %v", variant, err)
			}
		}
	}
}

func TestValidatePasswordRefusesProductTerms(t *testing.T) {
	for _, password := range []string{"ovumcy-secret-phrase", "My OVUMCY passphrase!", "xxxxxxxOvumCyxxxxxxx"} {
		if err := ValidatePassword(password); !errors.Is(err, ErrWeakPassword) {
			t.Fatalf("%q: want ErrWeakPassword, got %v", password, err)
		}
	}
	if err := ValidatePassword("correct horse battery staple"); err != nil {
		t.Fatalf("an ordinary passphrase must pass: %v", err)
	}
}

func TestValidatePasswordForLoginRefusesTheLogin(t *testing.T) {
	const login = "Carolyn.Reed@Example.com"
	for _, password := range []string{
		"carolyn.reed@example.com1",
		"x-CAROLYN.REED@EXAMPLE.COM-x",
	} {
		if err := ValidatePasswordForLogin(password, login); !errors.Is(err, ErrWeakPassword) {
			t.Fatalf("%q: want ErrWeakPassword, got %v", password, err)
		}
	}
	if err := ValidatePasswordForLogin("correct horse battery staple", login); err != nil {
		t.Fatalf("a password without the login must pass: %v", err)
	}
	// A login under four bytes is no context word: "abc" sits in nearly any
	// password by chance.
	if err := ValidatePasswordForLogin("correct horse abc staple", "abc"); err != nil {
		t.Fatalf("a three-byte login must not be checked: %v", err)
	}
	if err := ValidatePasswordForLogin("correct horse abcd staple", "abcd"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("a four-byte login must be checked, got %v", err)
	}
	// The plain rule still applies underneath.
	if err := ValidatePasswordForLogin("short", "someone@example.com"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("a short password must stay weak, got %v", err)
	}
}

// A 64-character Cyrillic passphrase (128 bytes) is accepted, hashed in the
// marked form, verifies, and no prefix of it does.
func TestLongMultiBytePassphraseRoundTrips(t *testing.T) {
	restore := SetHashCostForTests(bcrypt.MinCost)
	defer restore()

	passphrase := strings.Repeat("ж", 64)
	if len(passphrase) <= bcryptInputBytes {
		t.Fatalf("fixture is %d bytes, must exceed %d", len(passphrase), bcryptInputBytes)
	}
	hash, err := HashPassword(passphrase)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !strings.HasPrefix(hash, prehashMarker) {
		t.Fatal("a password over 72 bytes must carry the pre-hash marker")
	}
	if err := ComparePasswordHash(hash, passphrase); err != nil {
		t.Fatalf("verify: %v", err)
	}
	for _, wrong := range []string{
		passphrase[:bcryptInputBytes],
		passphrase + "x",
		strings.Repeat("ж", 63) + "з",
	} {
		if err := ComparePasswordHash(hash, wrong); err == nil {
			t.Fatalf("%d-byte wrong input verified", len(wrong))
		}
	}
	if PasswordHashNeedsRehash(hash) {
		t.Fatal("a marked hash at the current cost must not need a rehash")
	}
}

// A password of at most 72 bytes stays plain bcrypt, so existing accounts and
// a revert are unaffected: the stored hash is the bcrypt of the password.
func TestShortPasswordStaysPlainBcrypt(t *testing.T) {
	restore := SetHashCostForTests(bcrypt.MinCost)
	defer restore()

	for _, password := range []string{"correct horse battery staple", strings.Repeat("ж", 36)} {
		hash, err := HashPassword(password)
		if err != nil {
			t.Fatalf("hash: %v", err)
		}
		if strings.HasPrefix(hash, prehashMarker) {
			t.Fatalf("%d-byte password got the marked form", len(password))
		}
		if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
			t.Fatalf("plain bcrypt must verify the stored hash: %v", err)
		}
	}
}

// A hash made by the previous release (plain bcrypt, any cost) verifies, and
// a marked hash below the current cost is recognized for the login upgrade.
func TestLegacyHashesStillVerify(t *testing.T) {
	legacy, err := bcrypt.GenerateFromPassword([]byte("correct horse battery staple"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := ComparePasswordHash(string(legacy), "correct horse battery staple"); err != nil {
		t.Fatalf("legacy hash must verify: %v", err)
	}
	if err := ComparePasswordHash(string(legacy), "correct horse battery stapleX"); err == nil {
		t.Fatal("a different password verified against a legacy hash")
	}

	marked, err := bcrypt.GenerateFromPassword(prehashInput(strings.Repeat("ж", 64)), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("seed marked: %v", err)
	}
	if !PasswordHashNeedsRehash(prehashMarker + string(marked)) {
		t.Fatal("a marked hash below the current cost must need a rehash")
	}
}

// The compare of an over-72-byte input against a plain hash is a mismatch
// that still ran bcrypt: the same wall time, not an early return. Asserted by
// result here; the cost parity of the equalizer is pinned in services.
func TestComparePlainHashOverCeilingIsMismatchNotError(t *testing.T) {
	stored, err := bcrypt.GenerateFromPassword([]byte(strings.Repeat("b", 72)), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := ComparePasswordHash(string(stored), strings.Repeat("b", 500)); !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		t.Fatalf("want ErrMismatchedHashAndPassword, got %v", err)
	}
}
