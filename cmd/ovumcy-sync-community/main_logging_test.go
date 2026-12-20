package main

import (
	"encoding/json"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMainInstallsTheJSONLoggerForEveryLogCall runs main() on a command that
// returns cleanly and pins what it sets up before dispatching: every later
// log call in the process, the standard-library log package's included, is
// one JSON entry on stderr with a UTC timestamp.
func TestMainInstallsTheJSONLoggerForEveryLogCall(t *testing.T) {
	t.Setenv("DB_PATH", filepath.Join(t.TempDir(), "community.sqlite"))

	stderr, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatalf("create stderr file: %v", err)
	}
	previousStderr, previousArgs := os.Stderr, os.Args
	previousDefault, previousWriter, previousFlags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		os.Stderr, os.Args = previousStderr, previousArgs
		slog.SetDefault(previousDefault)
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
		_ = stderr.Close()
	})
	os.Stderr = stderr
	os.Args = []string{"ovumcy-sync-community", "migrate"}

	main()
	log.Printf("probe after main")

	raw, err := os.ReadFile(stderr.Name())
	if err != nil {
		t.Fatalf("read stderr file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var probe map[string]any
	for _, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("stderr line is not one JSON entry: %v: %q", err, line)
		}
		if entry["msg"] == "probe after main" {
			probe = entry
		}
	}
	if probe == nil {
		t.Fatalf("expected the log package's entry on stderr, got %q", raw)
	}
	if timestamp, _ := probe["time"].(string); !strings.HasSuffix(timestamp, "Z") {
		t.Fatalf("expected a UTC timestamp, got %q", timestamp)
	}
}
