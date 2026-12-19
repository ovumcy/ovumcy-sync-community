package security

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// bcrypt verifies only the first 72 bytes, so a 73-byte input used to match a
// stored 72-byte password. The compare now refuses it, and the rehash of a
// longer password stores the marked pre-hash form instead of failing.
func TestComparePasswordHashRefusesAnInputOverBcryptsCeiling(t *testing.T) {
	stored, err := bcrypt.GenerateFromPassword([]byte(strings.Repeat("a", 72)), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("seed hash: %v", err)
	}
	if err := ComparePasswordHash(string(stored), strings.Repeat("a", 72)); err != nil {
		t.Fatalf("the exact 72-byte password must still verify: %v", err)
	}
	longer := strings.Repeat("a", 73)
	if err := ComparePasswordHash(string(stored), longer); !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		t.Fatalf("a 73-byte input sharing the 72-byte prefix: want a mismatch, got %v", err)
	}

	rehash, err := HashPasswordForRehash(longer)
	if err != nil {
		t.Fatalf("rehash of a 73-byte password: %v", err)
	}
	if !strings.HasPrefix(rehash, prehashMarker) {
		t.Fatalf("rehash of a 73-byte password must be the marked form, got %q", rehash[:8])
	}
	if err := ComparePasswordHash(rehash, longer); err != nil {
		t.Fatalf("the rehash must verify its own password: %v", err)
	}
	if err := ComparePasswordHash(rehash, strings.Repeat("a", 72)); err == nil {
		t.Fatal("the 72-byte prefix must not verify against the marked hash")
	}
}
