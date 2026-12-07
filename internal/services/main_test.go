package services

import (
	"os"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// TestMain drops the bcrypt cost of every hash this package's tests generate
// to the minimum: a registration spends two hashes and a login a compare, and
// at the production cost the suite took longer than ten minutes in one
// process. Tests that assert the production cost (the rehash upgrade and the
// timing placeholder) opt back in through useProductionHashCost.
func TestMain(m *testing.M) {
	security.SetHashCostForTests(bcrypt.MinCost)
	os.Exit(m.Run())
}

// useProductionHashCost restores security.PasswordHashCost for the calling
// test only.
func useProductionHashCost(t *testing.T) {
	t.Helper()
	t.Cleanup(security.SetHashCostForTests(security.PasswordHashCost))
}
