package main

import (
	"errors"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

const runGateEnv = "PATCHCOV_TEST_RUN_GATE"

// TestMain lets the test binary stand in for the gate, so a test sees the exit
// code and the output that CI sees.
func TestMain(m *testing.M) {
	if os.Getenv(runGateEnv) == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// TestTheGateAnswersOnlyForACommittedMeasuredChange walks one small repository
// through the states a branch can be in when the gate is asked.
func TestTheGateAnswersOnlyForACommittedMeasuredChange(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	git := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gate := func(state, base string, wantCode int, want string) {
		t.Helper()
		command := exec.Command(self)
		command.Env = append(os.Environ(), runGateEnv+"=1", "COVERAGE_FILE=coverage.out", "BASE_REF="+base)
		output, err := command.CombinedOutput()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		if code := command.ProcessState.ExitCode(); code != wantCode || !strings.Contains(string(output), want) {
			t.Errorf("%s: exit %d, want %d and an answer that says %q:\n%s", state, code, wantCode, want, output)
		}
		if wantCode != 0 && strings.Contains(string(output), "gate OK") {
			t.Errorf("%s: a refusal reads as a pass:\n%s", state, output)
		}
	}

	const one = "package p\n\nfunc one() int {\n\treturn 1\n}\n"
	const two = "\nfunc two() int {\n\treturn 2\n}\n"
	const oneCovered = "mode: atomic\nexample.test/p/logic.go:3.16,5.2 1 1\n"

	git("init", "--quiet", "--initial-branch=main")
	git("config", "user.name", "test")
	git("config", "user.email", "test@example.com")
	git("config", "commit.gpgsign", "false")
	git("config", "core.hooksPath", "none")
	git("config", "core.autocrlf", "false")
	write("go.mod", "module example.test/p\n")
	write("logic.go", one)
	git("add", ".")
	git("commit", "--quiet", "-m", "base")
	write("coverage.out", oneCovered)

	git("switch", "--quiet", "--create", "change")
	gate("no commit", "main", 2, "since main change no file")

	write("logic.go", one+two)
	gate("edit not committed", "main", 2, "logic.go")
	git("commit", "--quiet", "-a", "-m", "change")
	gate("base is the branch itself", "change", 2, "since change change no file")
	gate("base does not exist", "no-such-branch", 2, "no-such-branch")

	write("coverage.out", oneCovered+"example.test/p/logic.go:7.16,9.2 1 0\n")
	gate("committed, not covered", "main", 1, "logic.go:8")
	const bothCovered = oneCovered + "example.test/p/logic.go:7.16,9.2 1 1\n"
	write("coverage.out", bothCovered)
	gate("committed, covered", "main", 0, "gate OK: 3 modified coverable line(s)")

	write("second.go", "package p\n\nfunc three() int {\n\treturn 3\n}\n")
	gate("untracked file", "main", 2, "second.go")
	git("add", "second.go")
	gate("staged file", "main", 2, "second.go")
	git("commit", "--quiet", "-m", "second file")
	gate("file the profile does not list", "main", 2, "second.go:4")
	write("coverage.out", bothCovered+"example.test/p/second.go:3.18,5.2 1 1\n")
	gate("file the profile lists", "main", 0, "gate OK: 6 modified coverable line(s)")

	write("README.md", "text\n")
	gate("document not committed", "main", 0, "gate OK: 6 modified coverable line(s)")

	git("switch", "--quiet", "--create", "documents", "main")
	git("add", "README.md")
	git("commit", "--quiet", "-m", "documents")
	gate("documents only", "main", 0, "nothing to cover. None of the 1 file(s) changed since main")
}

func TestUnmeasuredLinesNamesStatementsTheProfileNeverListed(t *testing.T) {
	t.Chdir(t.TempDir())
	write := func(name, source string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("logic.go", `package p

type shape struct{ sides int }

func count(s shape) int {
	return s.sides
}

func empty() {}

var double = func(n int) int {
	return 2 * n
}

func wired() {
	panic("unreachable") // codecov:ignore
}
`)
	write("other_platform.go", "//go:build neverbuilt\n\npackage p\n\nfunc f() int {\n\treturn 1\n}\n")

	cases := []struct {
		name  string
		file  string
		lines []int
		want  []string
	}{
		{"a statement", "logic.go", []int{6}, []string{"logic.go:6"}},
		{"a statement in a package-level closure", "logic.go", []int{12}, []string{"logic.go:12"}},
		{"declarations and an empty body", "logic.go", []int{1, 3, 9}, nil},
		{"a marked line", "logic.go", []int{16}, nil},
		{"a file this platform does not build", "other_platform.go", []int{6}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := unmeasuredLines(c.file, c.lines)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("unmeasuredLines(%s, %v) = %v, want %v", c.file, c.lines, got, c.want)
			}
		})
	}
}
