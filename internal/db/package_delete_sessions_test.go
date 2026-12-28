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

// packageRemoval matches a statement that can remove recovery_key_packages
// rows, under any schema prefix and quoting and with comments between tokens.
// A table rebuild shows as its DROP or as the RENAME of the old table.
var packageRemoval = func() *regexp.Regexp {
	const (
		gap    = `(?:\s|/\*.*?\*/|--[^\n]*\n)`
		schema = `(?:["'\x60\[]?\w+["'\x60\]]?` + gap + `*\.` + gap + `*)?`
		table  = gap + `+` + schema + `["'\x60\[]?recovery_key_packages\b["'\x60\]]?`
	)
	words := func(list ...string) string { return strings.Join(list, gap+`+`) }
	return regexp.MustCompile(`(?is)` + strings.Join([]string{
		`(?:` + strings.Join([]string{
			words(`DELETE`, `FROM`),
			words(`REPLACE`, `INTO`),
			words(`UPDATE`, `OR`, `REPLACE`),
			words(`DROP`, `TABLE`) + `(?:` + gap + `+` + words(`IF`, `EXISTS`) + `)?`,
		}, `|`) + `)` + table,
		words(`ALTER`, `TABLE`) + table + gap + `+RENAME` + gap + `+TO\b`,
		words(`CREATE`, `TABLE`) + `[^;]*recovery_key_packages[^;]*` + words(`ON`, `CONFLICT`, `REPLACE`),
	}, `|`))
}()

func TestPackageRemovalPatternSeesEverySpelling(t *testing.T) {
	for _, statement := range []string{
		`DELETE FROM recovery_key_packages`,
		"delete\n  from main.recovery_key_packages where account_id = ?",
		`DELETE FROM "main"."recovery_key_packages"`,
		"DELETE FROM [main] . [recovery_key_packages]",
		`DELETE /* old rows */ FROM recovery_key_packages`,
		"DELETE FROM -- old rows\n recovery_key_packages",
		`INSERT OR REPLACE INTO recovery_key_packages (account_id) VALUES (?)`,
		`REPLACE INTO recovery_key_packages (account_id) VALUES (?)`,
		`UPDATE OR REPLACE recovery_key_packages SET account_id = ?`,
		`DROP TABLE recovery_key_packages`,
		`DROP TABLE IF EXISTS main.recovery_key_packages`,
		`ALTER TABLE recovery_key_packages RENAME TO recovery_key_packages_old`,
		`CREATE TABLE recovery_key_packages (account_id TEXT PRIMARY KEY ON CONFLICT REPLACE)`,
	} {
		if !packageRemoval.MatchString(statement) {
			t.Errorf("not recognised: %q", statement)
		}
	}
	for _, statement := range []string{
		`SELECT 1 FROM recovery_key_packages`,
		`INSERT INTO recovery_key_packages (account_id) VALUES (?)`,
		`UPDATE recovery_key_packages SET updated_at = ?`,
		`ALTER TABLE recovery_key_packages ADD COLUMN note TEXT`,
		`DELETE FROM recovery_key_packages_archive`,
		"DELETE FROM sessions;\nSELECT 1 FROM recovery_key_packages",
	} {
		if match := packageRemoval.FindString(statement); match != "" {
			t.Errorf("wrongly matched %q in %q", match, statement)
		}
	}
}

// A session's expected_phrase_fingerprint_hex is a mint-time snapshot of the
// account's package. It stays sound only while no path removes a package row
// and leaves that account's sessions live: the only removals are the
// accountChildTables loop, which deletes sessions in the same transaction, and
// the accounts-row cascade, which takes both. The start-over in state_write.go
// is the one exception and keeps the sessions: it stores a registry in the same
// transaction, and while one is stored no session can put a package
// (TestAStartOverLeavesNoRoomForAPackage).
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
	quotedName := 0
	for _, source := range append(sources, migrations...) {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		body, err := os.ReadFile(source) // #nosec G304 -- a file name globbed from this package's own directory
		if err != nil {
			t.Fatalf("read %s: %v", source, err)
		}
		matches := packageRemoval.FindAll(body, -1)
		if source == "state_write.go" {
			if len(matches) != 1 {
				t.Errorf("%s removes package rows in %d places, want the start-over's one", source, len(matches))
			}
			matches = nil
		}
		for _, match := range matches {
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
