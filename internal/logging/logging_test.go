package logging

import (
	"bytes"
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

func TestErrorfAndWarnfSetTheLevelAndKeepTheText(t *testing.T) {
	// SetDefault points the log package at the new logger too.
	previous, previousWriter, previousFlags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(previous)
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})
	for level, write := range map[string]func(string, ...any){"ERROR": Errorf, "WARN": Warnf} {
		var sink bytes.Buffer
		slog.SetDefault(NewJSONLogger(&sink))
		write("close database: %v", errors.New("disk I/O error"))
		var entry map[string]any
		if err := json.Unmarshal(sink.Bytes(), &entry); err != nil {
			t.Fatalf("not JSON: %v", err)
		}
		if entry["level"] != level || entry["msg"] != "close database: disk I/O error" {
			t.Fatalf("entry = %v, want level %s and the formatted text", entry, level)
		}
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
