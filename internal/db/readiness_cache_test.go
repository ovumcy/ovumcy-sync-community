package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
)

func TestCheckReadyReusesItsAnswerWithinTheTTL(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)

	if err := store.CheckReady(context.Background()); err != nil {
		t.Fatalf("expected a migrated database to be ready, got %v", err)
	}

	recordAppliedMigration(t, dbPath, futureMigrationVersion)

	// Re-stamp the cached answer so a slow runner cannot outlast the TTL
	// between the two checks.
	store.ready.mu.Lock()
	store.ready.checkedAt = time.Now()
	store.ready.mu.Unlock()

	if err := store.CheckReady(context.Background()); err != nil {
		t.Fatalf("expected the cached ready answer within the TTL, got %v", err)
	}

	store.forgetReadiness()
	if err := store.CheckReady(context.Background()); err == nil {
		t.Fatal("expected a fresh check to refuse the schema-ahead database")
	}
}

func TestCheckReadyDoesNotCacheAnAnswerCutShortByTheCaller(t *testing.T) {
	store, _ := newFileBackedTestStore(t)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := store.CheckReady(cancelled); err == nil {
		t.Fatal("expected a cancelled check to fail")
	}

	if err := store.CheckReady(context.Background()); err != nil {
		t.Fatalf("expected the next caller to get a fresh answer, got %v", err)
	}
}

func TestCheckReadyFailsAtOnceAfterClose(t *testing.T) {
	store, _ := newFileBackedTestStore(t)

	if err := store.CheckReady(context.Background()); err != nil {
		t.Fatalf("expected a migrated database to be ready, got %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	if err := store.CheckReady(context.Background()); err == nil {
		t.Fatal("expected Close to drop the cached ready answer")
	}
}

// gateReadiness swaps the store's check for one that counts its runs and
// blocks until release is closed.
func gateReadiness(store *Store) (runs *atomic.Int32, started chan struct{}, release chan struct{}) {
	runs = &atomic.Int32{}
	started = make(chan struct{}, 64)
	release = make(chan struct{})
	store.ready.mu.Lock()
	store.ready.check = func(ctx context.Context) error {
		runs.Add(1)
		started <- struct{}{}
		<-release
		return store.checkReadyUncached(ctx)
	}
	store.ready.mu.Unlock()
	return runs, started, release
}

func TestConcurrentCheckReadyCallersShareOneCheck(t *testing.T) {
	store, _ := newFileBackedTestStore(t)
	runs, started, release := gateReadiness(store)
	// A goroutine scheduled late on a loaded runner must still land inside
	// the cache window of the completed check.
	store.ready.mu.Lock()
	store.ready.ttl = time.Hour
	store.ready.mu.Unlock()

	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- store.CheckReady(context.Background())
		}()
	}
	<-started
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("expected every concurrent caller to see ready, got %v", err)
		}
	}
	if got := runs.Load(); got != 1 {
		t.Fatalf("expected one shared check, got %d", got)
	}
}

// TestCheckReadyCallerGivingUpStillCachesTheAnswer: the caller that started
// the check cancels mid-query; the check finishes and its answer serves the
// next caller without a second run.
func TestCheckReadyCallerGivingUpStillCachesTheAnswer(t *testing.T) {
	store, _ := newFileBackedTestStore(t)
	runs, started, release := gateReadiness(store)

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- store.CheckReady(ctx) }()
	<-started
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected the cancelled caller to get context.Canceled, got %v", err)
	}

	close(release)
	if err := store.CheckReady(context.Background()); err != nil {
		t.Fatalf("expected the finished check's ready answer, got %v", err)
	}
	if got := runs.Load(); got != 1 {
		t.Fatalf("expected the cancelled caller's check to be reused, got %d runs", got)
	}
}

// TestCheckReadyWaiterKeepsItsOwnDeadline: a caller waiting on someone else's
// check returns when its own deadline passes, not when the check ends.
func TestCheckReadyWaiterKeepsItsOwnDeadline(t *testing.T) {
	store, _ := newFileBackedTestStore(t)
	_, started, release := gateReadiness(store)

	first := make(chan error, 1)
	go func() { first <- store.CheckReady(context.Background()) }()
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := store.CheckReady(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected the waiter's own deadline, got %v", err)
	}
	// The gated check finishes before the test's cleanup closes the store.
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("expected the started check to answer ready, got %v", err)
	}
}

func TestCheckReadyTurnsAPanickingCheckIntoNotReady(t *testing.T) {
	logged := captureJSONLog(t)
	store, _ := newFileBackedTestStore(t)
	store.ready.mu.Lock()
	store.ready.check = func(context.Context) error { panic("driver bug") }
	store.ready.mu.Unlock()

	if err := store.CheckReady(context.Background()); err == nil {
		t.Fatal("expected a panicking check to answer not ready")
	}
	entries := logged()
	if len(entries) != 1 || entries[0]["reason"] != "readiness check panicked: string" {
		t.Fatalf("log = %v, want one entry with the panic's type and not its value", entries)
	}
}

// captureJSONLog installs the process logger over a buffer; the returned
// function reads the entries written so far. A check logs before its caller
// gets the answer, so a read after CheckReady does not race.
func captureJSONLog(t *testing.T) func() []map[string]any {
	t.Helper()
	var sink bytes.Buffer
	// SetDefault points the log package at the new logger too.
	previous, previousWriter, previousFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(logging.NewJSONLogger(&sink))
	t.Cleanup(func() {
		slog.SetDefault(previous)
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})
	return func() []map[string]any {
		t.Helper()
		var entries []map[string]any
		decoder := json.NewDecoder(bytes.NewReader(sink.Bytes()))
		for decoder.More() {
			var entry map[string]any
			if err := decoder.Decode(&entry); err != nil {
				t.Fatalf("log entry is not JSON: %v", err)
			}
			entries = append(entries, entry)
		}
		return entries
	}
}

func TestCheckReadyLogsWhyItIsNotReady(t *testing.T) {
	logged := captureJSONLog(t)
	store, dbPath := newFileBackedTestStore(t)
	if err := store.CheckReady(context.Background()); err != nil {
		t.Fatalf("a migrated database is ready, got %v", err)
	}
	if entries := logged(); len(entries) != 0 {
		t.Fatalf("a ready answer logged %v", entries)
	}

	recordAppliedMigration(t, dbPath, futureMigrationVersion)
	store.forgetReadiness()
	if err := store.CheckReady(context.Background()); err == nil {
		t.Fatal("a database ahead of the build is not ready")
	}
	entries := logged()
	if len(entries) != 1 {
		t.Fatalf("log = %v, want one entry", entries)
	}
	reason, _ := entries[0]["reason"].(string)
	if entries[0]["level"] != "ERROR" || entries[0]["msg"] != "not ready" || !strings.Contains(reason, futureMigrationVersion) {
		t.Fatalf("entry = %v, want an ERROR that names the unknown migration", entries[0])
	}
}

func TestCheckReadyLogsAReasonOnceUntilItChangesOrTimePasses(t *testing.T) {
	logged := captureJSONLog(t)
	store, _ := newFileBackedTestStore(t)
	var answer error
	store.ready.mu.Lock()
	// An answer must outlive its caller's look at it, or CheckReady asks again
	// without end; forgetReadiness below is what makes each call a fresh check.
	store.ready.ttl = time.Hour
	store.ready.check = func(context.Context) error { return answer }
	store.ready.mu.Unlock()

	check := func(err error, wantEntries int, wantMessage string) {
		t.Helper()
		answer = err
		store.forgetReadiness()
		_ = store.CheckReady(context.Background())
		entries := logged()
		if len(entries) != wantEntries {
			t.Fatalf("log = %v, want %d entries", entries, wantEntries)
		}
		if last := entries[len(entries)-1]; last["msg"] != wantMessage {
			t.Fatalf("last entry = %v, want %q", last, wantMessage)
		}
	}

	locked, full := errors.New("database is locked"), errors.New("disk is full")
	check(locked, 1, "not ready")
	check(locked, 1, "not ready")
	check(full, 2, "not ready")

	store.ready.mu.Lock()
	store.ready.loggedAt = time.Now().Add(-readinessLogInterval)
	store.ready.mu.Unlock()
	check(full, 3, "not ready")

	check(nil, 4, "ready again")
	check(nil, 4, "ready again")
	check(full, 5, "not ready")
}
