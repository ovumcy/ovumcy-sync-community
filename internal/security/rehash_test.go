package security

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// bcrypt verifies only the first 72 bytes, so a 73-byte password can match a
// stored 72-byte one; its rehash must fail rather than store a hash of
// different input.
func TestHashPasswordForRehashRefusesAPasswordOverBcryptsCeiling(t *testing.T) {
	stored, err := bcrypt.GenerateFromPassword([]byte(strings.Repeat("a", 72)), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("seed hash: %v", err)
	}
	longer := strings.Repeat("a", 73)
	if err := ComparePasswordHash(string(stored), longer); err != nil {
		t.Fatalf("a 73-byte password sharing the 72-byte prefix should verify: %v", err)
	}
	if _, err := HashPasswordForRehash(longer); !errors.Is(err, bcrypt.ErrPasswordTooLong) {
		t.Fatalf("rehash of a 73-byte password: want ErrPasswordTooLong, got %v", err)
	}
}
