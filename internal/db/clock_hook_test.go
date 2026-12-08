package db

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// No file that ships in the binary may move the session guard's clock: every
// .go file under the module that is not a test file, bar the one that
// defines the hook.
func TestSetClockForTestsHasNoProductionCaller(t *testing.T) {
	const hook = "SetClockForTests"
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
		if filepath.Base(path) == "sqlite.go" && filepath.Base(filepath.Dir(path)) == "db" {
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
