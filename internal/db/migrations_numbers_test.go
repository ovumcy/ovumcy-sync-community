package db

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

var migrationFileName = regexp.MustCompile(`^(\d{4})_[a-z0-9_]+\.sql$`)

// migrationNumberProblems names every file that carries no four-digit number
// and every number that more than one file carries. No files at all is a
// problem too: there was nothing to check.
func migrationNumberProblems(names []string) []string {
	if len(names) == 0 {
		return []string{"no migration files found"}
	}
	var problems []string
	holder := make(map[string]string, len(names))
	for _, name := range names {
		match := migrationFileName.FindStringSubmatch(name)
		if match == nil {
			problems = append(problems, fmt.Sprintf("%s is not named NNNN_description.sql", name))
			continue
		}
		if first, taken := holder[match[1]]; taken {
			problems = append(problems, fmt.Sprintf("%s and %s both carry number %s; give the one that is not released yet the next free number", first, name, match[1]))
			continue
		}
		holder[match[1]] = name
	}
	return problems
}

// The runner keys on the whole file name, so two files with one number both
// apply, in the order of their descriptions. Two branches that each take the
// next free number merge without a conflict, and only this test notices.
func TestEveryMigrationHasItsOwnNumber(t *testing.T) {
	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		t.Fatalf("read embedded migrations: %v", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	for _, problem := range migrationNumberProblems(names) {
		t.Error(problem)
	}
}

func TestMigrationNumberProblemsNamesEachFault(t *testing.T) {
	cases := []struct {
		name  string
		files []string
		want  []string
	}{
		{"distinct numbers, a gap included", []string{"0001_init.sql", "0003_totp.sql"}, nil},
		{"one number twice", []string{"0018_inactive_sweep_heartbeat.sql", "0018_pending_password_resets.sql"},
			[]string{"0018_inactive_sweep_heartbeat.sql and 0018_pending_password_resets.sql both carry number 0018"}},
		{"no number", []string{"init.sql"}, []string{"init.sql is not named"}},
		{"a short number", []string{"0018_a.sql", "18_b.sql"}, []string{"18_b.sql is not named"}},
		{"no files", nil, []string{"no migration files found"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := migrationNumberProblems(tc.files)
			if len(got) != len(tc.want) {
				t.Fatalf("got %q, want %d problem(s) %q", got, len(tc.want), tc.want)
			}
			for i := range tc.want {
				if !strings.Contains(got[i], tc.want[i]) {
					t.Errorf("problem %d is %q, want it to contain %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}
