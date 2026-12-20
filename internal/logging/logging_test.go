package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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
