package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

type panickingExpiredRowsSweeper struct {
	calls atomic.Int32
}

func (s *panickingExpiredRowsSweeper) Run(context.Context, int) (services.ExpiredRowsSweepResult, error) {
	if s.calls.Add(1) == 1 {
		panic("row text that must not be logged: leak@example.com")
	}
	return services.ExpiredRowsSweepResult{}, nil
}

type panickingLapsedSweeper struct {
	calls atomic.Int32
}

func (s *panickingLapsedSweeper) Run(context.Context, int, bool) (services.LapsedAccountSweepResult, error) {
	if s.calls.Add(1) == 1 {
		panic("row text that must not be logged: leak@example.com")
	}
	return services.LapsedAccountSweepResult{}, nil
}

type panickingInactiveSweeper struct {
	calls atomic.Int32
}

func (s *panickingInactiveSweeper) Run(context.Context, int) (services.InactiveAccountSweepResult, error) {
	if s.calls.Add(1) == 1 {
		panic("row text that must not be logged: leak@example.com")
	}
	return services.InactiveAccountSweepResult{}, nil
}

type syncedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A pass that panics is logged by type only and the loop runs its next pass.
func TestSweepLoopsSurviveAPanickingPass(t *testing.T) {
	previous := slog.Default()
	sink := &syncedBuffer{}
	slog.SetDefault(logging.NewJSONLogger(sink))
	t.Cleanup(func() { slog.SetDefault(previous) })

	expired := &panickingExpiredRowsSweeper{}
	lapsed := &panickingLapsedSweeper{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var done sync.WaitGroup
	inactive := &panickingInactiveSweeper{}
	done.Add(3)
	go func() {
		defer done.Done()
		runInactiveAccountSweepLoop(ctx, inactive, 5*time.Millisecond)
	}()
	go func() {
		defer done.Done()
		runExpiredRowsSweepLoop(ctx, expired, 5*time.Millisecond, 10)
	}()
	go func() {
		defer done.Done()
		runLapsedAccountSweepLoop(ctx, lapsed, 5*time.Millisecond, 10)
	}()

	deadline := time.Now().Add(10 * time.Second)
	for expired.calls.Load() < 2 || lapsed.calls.Load() < 2 || inactive.calls.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("a loop stopped after a panic: expired=%d lapsed=%d", expired.calls.Load(), lapsed.calls.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	done.Wait()

	logged := sink.String()
	if strings.Contains(logged, "leak@example.com") {
		t.Fatalf("the panic value reached the log: %s", logged)
	}
	for _, name := range []string{"expired-rows sweep", "lapsed-account sweep", "inactive-account sweep"} {
		if !strings.Contains(logged, `"sweep":"`+name+`"`) || !strings.Contains(logged, `"panic_type":"string"`) {
			t.Fatalf("missing the recovered-panic entry for %s: %s", name, logged)
		}
	}
}
