package main

import (
	"testing"
)

// TestPeerAddressStripperReportsAWriteFailure: a log sink that refuses the
// line surfaces its error and reports nothing written, so log.Logger sees the
// failure instead of a silently dropped line.
func TestPeerAddressStripperReportsAWriteFailure(t *testing.T) {
	n, err := peerAddressStripper{&failingWriter{failAfter: 0}}.Write([]byte("http: TLS handshake error from 203.0.113.7:4431: EOF\n"))
	if err == nil {
		t.Fatal("want the sink error, got nil")
	}
	if n != 0 {
		t.Fatalf("want 0 bytes reported on failure, got %d", n)
	}
}
