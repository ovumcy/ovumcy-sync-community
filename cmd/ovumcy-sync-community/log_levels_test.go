package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/config"
	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

type logEntry struct {
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

func parseLogEntries(t *testing.T, raw string) []logEntry {
	t.Helper()
	var entries []logEntry
	for line := range strings.Lines(raw) {
		var entry logEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not one JSON entry: %v: %q", err, line)
		}
		entries = append(entries, entry)
	}
	return entries
}

func captureProcessLog(t *testing.T) *syncBuffer {
	t.Helper()
	sink := &syncBuffer{}
	// SetDefault points the log package at the new logger too.
	previous, previousWriter, previousFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(logging.NewJSONLogger(sink))
	t.Cleanup(func() {
		slog.SetDefault(previous)
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})
	return sink
}

const fatalChildVariable = "OVUMCY_TEST_FATAL_CHILD"

// A failed command ends the process, so main runs in a child: this test binary
// again, on this test alone.
func TestMainLogsAFatalErrorAtErrorLevel(t *testing.T) {
	if os.Getenv(fatalChildVariable) != "" {
		os.Args = []string{"ovumcy-sync-community", "no-such-command"}
		main()
		return
	}
	child := exec.Command(os.Args[0], "-test.run=^TestMainLogsAFatalErrorAtErrorLevel$")
	child.Env = append(os.Environ(), fatalChildVariable+"=1")
	var stderr bytes.Buffer
	child.Stderr = &stderr
	var exit *exec.ExitError
	if err := child.Run(); !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("child ended with %v, want exit code 1", err)
	}
	entries := parseLogEntries(t, stderr.String())
	if len(entries) != 1 || entries[0].Level != "ERROR" || !strings.Contains(entries[0].Msg, "no-such-command") {
		t.Fatalf("log = %+v, want one ERROR that names the command", entries)
	}
}

func TestSweepLoopsLogFailuresAtErrorLevel(t *testing.T) {
	boom := errors.New("disk full")
	for name, start := range map[string]func(ctx context.Context) (observe func(t *testing.T)){
		"lapsed-account sweep": func(ctx context.Context) func(t *testing.T) {
			sweeper := newRecordingSweeper(services.LapsedAccountSweepResult{}, boom)
			go runLapsedAccountSweepLoop(ctx, sweeper, time.Millisecond, 0)
			return sweeper.waitForRun
		},
		"expired-rows sweep": func(ctx context.Context) func(t *testing.T) {
			sweeper := newRecordingExpiredRowsSweeper(services.ExpiredRowsSweepResult{}, boom)
			go runExpiredRowsSweepLoop(ctx, sweeper, time.Millisecond, 0)
			return sweeper.waitForRun
		},
		"inactive-account sweep": func(ctx context.Context) func(t *testing.T) {
			sweeper := &recordingInactiveSweeper{err: boom, observed: make(chan struct{}, 4)}
			go runInactiveAccountSweepLoop(ctx, sweeper, time.Millisecond)
			return func(t *testing.T) {
				t.Helper()
				select {
				case <-sweeper.observed:
				case <-time.After(5 * time.Second):
					t.Fatal("loop never ran")
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			sink := captureProcessLog(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			observe := start(ctx)
			// The second run starts after the first one's error is logged.
			observe(t)
			observe(t)
			entries := parseLogEntries(t, sink.String())
			if len(entries) == 0 || entries[0] != (logEntry{Level: "ERROR", Msg: name + ": disk full"}) {
				t.Fatalf("log = %+v, want the failure at ERROR", entries)
			}
		})
	}
}

func TestASweepCutShortByTheShutdownIsNoError(t *testing.T) {
	sink := captureProcessLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	logSweepError(ctx, "expired-rows sweep", context.Canceled)
	entries := parseLogEntries(t, sink.String())
	if len(entries) != 1 || entries[0].Level != "WARN" {
		t.Fatalf("log = %+v, want one WARN", entries)
	}
}

type closerFunc func() error

func (c closerFunc) Close() error { return c() }

func TestCloseDatabaseLogsAFailureAtErrorLevel(t *testing.T) {
	sink := captureProcessLog(t)
	closeDatabase(closerFunc(func() error { return nil }))
	if logged := sink.String(); logged != "" {
		t.Fatalf("a clean close logged %q", logged)
	}
	closeDatabase(closerFunc(func() error { return errors.New("disk I/O error") }))
	entries := parseLogEntries(t, sink.String())
	if len(entries) != 1 || entries[0] != (logEntry{Level: "ERROR", Msg: "close database: disk I/O error"}) {
		t.Fatalf("log = %+v, want one ERROR with the cause", entries)
	}
}

func TestServerErrorLogWritesWarnings(t *testing.T) {
	sink := captureProcessLog(t)
	newHTTPServer(config.Config{}, nil).ErrorLog.Printf("http: TLS handshake error from 198.51.100.7:52114: EOF")
	entries := parseLogEntries(t, sink.String())
	if len(entries) != 1 || entries[0] != (logEntry{Level: "WARN", Msg: "http: TLS handshake error from <peer>: EOF"}) {
		t.Fatalf("log = %+v, want one WARN without the address", entries)
	}
}
