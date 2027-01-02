// Package logging builds the process logger: one JSON object per line, with a
// UTC timestamp that carries its zone, so entries from several hosts sort and
// correlate without guessing an offset.
package logging

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"
)

// NewJSONLogger returns a logger that writes one JSON entry per line to w. The
// time field is RFC 3339 in UTC ("...Z"). A JSON encoder escapes line breaks,
// so a value can never split an entry.
func NewJSONLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
			if len(groups) == 0 && attr.Key == slog.TimeKey && attr.Value.Kind() == slog.KindTime {
				attr.Value = slog.TimeValue(attr.Value.Time().UTC().Truncate(time.Millisecond))
			}
			return attr
		},
	}))
}

// Errorf logs a failure at ERROR through the process logger. The standard log
// package's calls are written at INFO, where an alert by level misses them; use
// them for notices only.
func Errorf(format string, args ...any) {
	slog.Error(fmt.Sprintf(format, args...))
}

// Warnf logs at WARN what works but needs the operator's attention.
func Warnf(format string, args ...any) {
	slog.Warn(fmt.Sprintf(format, args...))
}

// Failuref logs what failed while it ran under ctx: at ERROR, or at WARN when
// ctx was cancelled. Then a shutdown or a client that hung up cut the work
// short, and an alert must not fire on what any client can cause.
func Failuref(ctx context.Context, format string, args ...any) {
	if errors.Is(ctx.Err(), context.Canceled) {
		Warnf(format, args...)
		return
	}
	Errorf(format, args...)
}

// ErrorClass names an error by the dynamic type of the innermost error in its
// chain, never by its text: a store or driver error can carry SQL or row data
// in its message, a type name cannot.
func ErrorClass(err error) string {
	if err == nil {
		return ""
	}
	for {
		var next error
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			if members := joined.Unwrap(); len(members) > 0 {
				next = members[0]
			}
		} else {
			next = errors.Unwrap(err)
		}
		if next == nil {
			return fmt.Sprintf("%T", err)
		}
		err = next
	}
}
