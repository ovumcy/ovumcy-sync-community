package db

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A session's expected_phrase_fingerprint_hex is a mint-time snapshot of the
// account's package. It stays sound only while no path removes a package row
// and leaves that account's sessions live: the only removals are the
// accountChildTables loop, which deletes sessions in the same transaction, and
// the accounts-row cascade, which takes both.
func TestEveryPackageDeleteAlsoDeletesSessions(t *testing.T) {
	children := accountChildTables[:]
	if !slices.Contains(children, "recovery_key_packages") || !slices.Contains(children, "sessions") {
		t.Fatalf("accountChildTables %v must erase recovery_key_packages and sessions together", children)
	}

	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("list sources: %v", err)
	}
	migrations, err := filepath.Glob(filepath.Join("migrations", "*.sql"))
	if err != nil {
		t.Fatalf("list migrations: %v", err)
	}
	removal := regexp.MustCompile(`(?is)(DELETE\s+FROM|REPLACE\s+INTO|INSERT\s+OR\s+REPLACE\s+INTO)\s+(main\.)?["'\x60\[]?recovery_key_packages\b|CREATE\s+TABLE[^;]*recovery_key_packages[^;]*ON\s+CONFLICT\s+REPLACE`)
	quotedName := 0
	for _, source := range append(sources, migrations...) {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		body, err := os.ReadFile(source) // #nosec G304 -- a file name globbed from this package's own directory
		if err != nil {
			t.Fatalf("read %s: %v", source, err)
		}
		if match := removal.Find(body); match != nil {
			t.Errorf("%s removes package rows directly (%q): delete them through deleteAccountChildRows so sessions go too", source, match)
		}
		if strings.HasSuffix(source, ".go") {
			quotedName += strings.Count(string(body), `"recovery_key_packages"`)
		}
	}
	if quotedName != 1 {
		t.Errorf("the quoted table name appears %d times outside tests; only the accountChildTables entry may name it for a computed statement", quotedName)
	}

	store := openTestStore(t)
	for _, table := range []string{"recovery_key_packages", "sessions"} {
		var onDelete string
		if err := store.db.QueryRowContext(context.Background(),
			`SELECT on_delete FROM pragma_foreign_key_list(?) WHERE "table" = 'accounts'`, table,
		).Scan(&onDelete); err != nil {
			t.Fatalf("read %s foreign key to accounts: %v", table, err)
		}
		if onDelete != "CASCADE" {
			t.Errorf("%s: ON DELETE %s, want CASCADE so an accounts-row delete takes it with the other", table, onDelete)
		}
	}
}
