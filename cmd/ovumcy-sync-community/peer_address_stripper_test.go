package main

import (
	"errors"
	"testing"
)

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

// TestPeerAddressStripperReportsAWriteFailure: a log sink that refuses the
// line surfaces its error and reports nothing written, so log.Logger sees the
// failure instead of a silently dropped line.
func TestPeerAddressStripperReportsAWriteFailure(t *testing.T) {
	sinkErr := errors.New("sink closed")
	n, err := peerAddressStripper{failingWriter{sinkErr}}.Write([]byte("http: TLS handshake error from 203.0.113.7:4431: EOF\n"))
	if !errors.Is(err, sinkErr) {
		t.Fatalf("want the sink error, got %v", err)
	}
	if n != 0 {
		t.Fatalf("want 0 bytes reported on failure, got %d", n)
	}
}
