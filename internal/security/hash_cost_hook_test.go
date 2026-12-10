package security

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// A process that did not call the hook hashes at the production cost.
func TestHashCostDefaultsToPasswordHashCost(t *testing.T) {
	if hashCost != PasswordHashCost {
		t.Fatalf("hashCost %d != PasswordHashCost %d outside a hook call", hashCost, PasswordHashCost)
	}
}

func TestSetHashCostForTestsLowersAndRestores(t *testing.T) {
	restore := SetHashCostForTests(bcrypt.MinCost)

	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if cost, _ := bcrypt.Cost([]byte(hash)); cost != bcrypt.MinCost {
		t.Fatalf("hash cost %d, want %d", cost, bcrypt.MinCost)
	}
	_, recoveryHash, err := NewRecoveryCode()
	if err != nil {
		t.Fatalf("recovery code: %v", err)
	}
	if cost, _ := bcrypt.Cost([]byte(recoveryHash)); cost != bcrypt.MinCost {
		t.Fatalf("recovery hash cost %d, want %d", cost, bcrypt.MinCost)
	}
	if PasswordHashNeedsRehash(hash) {
		t.Fatal("a hash at the lowered cost must not need a rehash")
	}
	rehash, err := HashPasswordForRehash("short")
	if err != nil {
		t.Fatalf("rehash: %v", err)
	}
	if cost, _ := bcrypt.Cost([]byte(rehash)); cost != bcrypt.MinCost {
		t.Fatalf("rehash cost %d, want the lowered %d", cost, bcrypt.MinCost)
	}

	restore()
	if hashCost != PasswordHashCost {
		t.Fatalf("restore left cost %d, want %d", hashCost, PasswordHashCost)
	}
	if !PasswordHashNeedsRehash(hash) {
		t.Fatal("after restore the lowered hash must need a rehash")
	}
}

// No file that ships in the binary may call the hook: every .go file under
// the module that is not a test file, bar the one that defines it.
func TestSetHashCostForTestsHasNoProductionCaller(t *testing.T) {
	const hook = "SetHashCostForTests"
	seen := 0
	err := filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".claude", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		seen++
		if filepath.Base(path) == "password.go" && filepath.Base(filepath.Dir(path)) == "security" {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(body), hook) {
			t.Errorf("%s names %s: the hook is for test files only", path, hook)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if seen < 20 {
		t.Fatalf("walked only %d non-test files; the guard is not reading the module", seen)
	}
}
