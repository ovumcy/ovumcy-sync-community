package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

type recordingInactiveSweeper struct {
	mu       sync.Mutex
	calls    int
	result   services.InactiveAccountSweepResult
	err      error
	observed chan struct{}
}

func (s *recordingInactiveSweeper) Run(context.Context, int) (services.InactiveAccountSweepResult, error) {
	s.mu.Lock()
	s.calls++
	result, err := s.result, s.err
	s.mu.Unlock()
	select {
	case s.observed <- struct{}{}:
	default:
	}
	return result, err
}

// captureSweepLog redirects the standard logger for the test's duration,
// safe for the loop goroutine to write while the test reads.
func captureSweepLog(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return buf
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestInactiveAccountSweepIntervalIsOffWithoutRetention(t *testing.T) {
	if got := inactiveAccountSweepInterval(0); got != 0 {
		t.Fatalf("interval with retention off = %v, want 0", got)
	}
	if got := inactiveAccountSweepInterval(-time.Hour); got != 0 {
		t.Fatalf("interval with a negative retention = %v, want 0", got)
	}
	if got := inactiveAccountSweepInterval(90 * 24 * time.Hour); got != 24*time.Hour {
		t.Fatalf("interval with retention set = %v, want 24h", got)
	}
}

func TestInactiveAccountSweepLoopDisabledNeverRuns(t *testing.T) {
	logs := captureSweepLog(t)
	sweeper := &recordingInactiveSweeper{observed: make(chan struct{}, 4)}
	runInactiveAccountSweepLoop(context.Background(), sweeper, 0)
	if sweeper.calls != 0 {
		t.Fatalf("disabled loop ran %d times", sweeper.calls)
	}
	if !strings.Contains(logs.String(), "inactive-account sweep: off") {
		t.Fatalf("disabled loop did not say so: %q", logs.String())
	}
}

func TestInactiveAccountSweepLoopLogsACreditedGapAndNothingElse(t *testing.T) {
	logs := captureSweepLog(t)
	sweeper := &recordingInactiveSweeper{
		result:   services.InactiveAccountSweepResult{DormancyCredited: true},
		observed: make(chan struct{}, 4),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runInactiveAccountSweepLoop(ctx, sweeper, 5*time.Millisecond)
		close(done)
	}()
	select {
	case <-sweeper.observed:
	case <-time.After(5 * time.Second):
		t.Fatal("loop never ran")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not stop on cancel")
	}
	out := logs.String()
	if !strings.Contains(out, "restarted the inactivity count of every self-hosted account, erased nothing") {
		t.Fatalf("log %q does not report the credited gap", out)
	}
	if strings.Contains(out, "deleted") || strings.Contains(out, "account_id=") {
		t.Fatalf("a credited run logged an erase or an account id: %q", out)
	}
}

func TestInactiveAccountSweepLoopLogsIdsAndErrorsThenStops(t *testing.T) {
	logs := captureSweepLog(t)
	sweeper := &recordingInactiveSweeper{
		result: services.InactiveAccountSweepResult{
			Examined: 2, Deleted: 1, DeletedAccountIDs: []string{"acct-1"}, SkippedAccountIDs: []string{"acct-2"},
		},
		err:      errors.New("delete inactive account: disk full"),
		observed: make(chan struct{}, 4),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runInactiveAccountSweepLoop(ctx, sweeper, 5*time.Millisecond)
		close(done)
	}()
	select {
	case <-sweeper.observed:
	case <-time.After(5 * time.Second):
		t.Fatal("loop never ran")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not stop on cancel")
	}
	out := logs.String()
	for _, want := range []string{"examined 2 accounts, deleted 1", "deleted account_id=acct-1", "could not erase an account; skipped until the next run account_id=acct-2", "inactive-account sweep: delete inactive account: disk full"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log %q lacks %q", out, want)
		}
	}
}
