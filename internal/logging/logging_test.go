package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestNewJSONLoggerWritesOneUTCEntryPerLine(t *testing.T) {
	var sink bytes.Buffer
	NewJSONLogger(&sink).Info("event", "value", "line one\nline two")

	if strings.Count(strings.TrimRight(sink.String(), "\n"), "\n") != 0 {
		t.Fatalf("an entry must be one line: %q", sink.String())
	}
	var entry map[string]any
	if err := json.Unmarshal(sink.Bytes(), &entry); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	stamp, _ := entry["time"].(string)
	parsed, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil || !strings.HasSuffix(stamp, "Z") || parsed.Location() != time.UTC {
		t.Fatalf("expected a UTC timestamp with an explicit zone, got %q", stamp)
	}
}

func TestTheFormattingCallsSetTheLevelAndKeepTheText(t *testing.T) {
	// SetDefault points the log package at the new logger too.
	previous, previousWriter, previousFlags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(previous)
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	outOfTime, stop := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer stop()
	failure := func(ctx context.Context) func(string, ...any) {
		return func(format string, args ...any) { Failuref(ctx, format, args...) }
	}
	for name, call := range map[string]struct {
		write func(string, ...any)
		level string
	}{
		"Errorf":                      {Errorf, "ERROR"},
		"Warnf":                       {Warnf, "WARN"},
		"Failuref":                    {failure(context.Background()), "ERROR"},
		"Failuref, work cut short":    {failure(cancelled), "WARN"},
		"Failuref, work ran too long": {failure(outOfTime), "ERROR"},
	} {
		t.Run(name, func(t *testing.T) {
			var sink bytes.Buffer
			slog.SetDefault(NewJSONLogger(&sink))
			call.write("close database: %v", errors.New("disk I/O error"))
			var entry map[string]any
			if err := json.Unmarshal(sink.Bytes(), &entry); err != nil {
				t.Fatalf("not JSON: %v", err)
			}
			if entry["level"] != call.level || entry["msg"] != "close database: disk I/O error" {
				t.Fatalf("entry = %v, want level %s and the formatted text", entry, call.level)
			}
		})
	}
}

func TestErrorClassNamesTheInnermostTypeNotTheText(t *testing.T) {
	inner := errors.New("secret row text")
	if got := ErrorClass(fmt.Errorf("wrap: %w", fmt.Errorf("again: %w", inner))); got != "*errors.errorString" {
		t.Fatalf("unexpected class %q", got)
	}
	if got := ErrorClass(errors.Join(inner, errors.New("other"))); got != "*errors.errorString" {
		t.Fatalf("unexpected joined class %q", got)
	}
	if ErrorClass(nil) != "" {
		t.Fatal("a nil error has no class")
	}
}
