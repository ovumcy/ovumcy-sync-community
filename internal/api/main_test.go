package api

import (
	"os"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// TestMain drops the bcrypt cost of every hash this package's tests generate
// to the minimum, as internal/services does: nearly every test registers an
// account, and at the production cost the package dominated the suite's run.
// No test here asserts the production cost.
func TestMain(m *testing.M) {
	security.SetHashCostForTests(bcrypt.MinCost)
	os.Exit(m.Run())
}
