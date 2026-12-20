package services

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
)

// fakeInactiveStore serves a fixed id list in keyset pages and answers each
// delete from deleteErrs (nil when absent).
type fakeInactiveStore struct {
	ids         []string
	deleteErrs  map[string]error
	cutoffs     []time.Time
	deleted     []string
	checkpoints int
	listErr     error
}

func (f *fakeInactiveStore) ListInactiveSelfHostedAccountIDs(_ context.Context, cutoff time.Time, afterID string, limit int) ([]string, error) {
	f.cutoffs = append(f.cutoffs, cutoff)
	if f.listErr != nil {
		return nil, f.listErr
	}
	var page []string
	for _, id := range f.ids {
		if id > afterID && len(page) < limit {
			page = append(page, id)
		}
	}
	return page, nil
}

func (f *fakeInactiveStore) DeleteInactiveSelfHostedAccount(_ context.Context, accountID string, _ time.Time) error {
	if err := f.deleteErrs[accountID]; err != nil {
		return err
	}
	f.deleted = append(f.deleted, accountID)
	return nil
}

func (f *fakeInactiveStore) CheckpointAfterErase(context.Context) { f.checkpoints++ }

func newFakeInactiveSweep(store *fakeInactiveStore, retention time.Duration, now time.Time) *InactiveAccountSweepService {
	return &InactiveAccountSweepService{store: store, now: func() time.Time { return now }, retention: retention}
}

func TestInactiveSweepDrainsEveryPageAgainstOneCutoff(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	store := &fakeInactiveStore{
		ids:        []string{"a", "b", "c", "d", "e"},
		deleteErrs: map[string]error{"c": db.ErrNotFound},
	}
	result, err := newFakeInactiveSweep(store, 90*24*time.Hour, now).Run(context.Background(), 2)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if result.Examined != 5 || result.Deleted != 4 || !slices.Equal(result.DeletedAccountIDs, []string{"a", "b", "d", "e"}) {
		t.Fatalf("result = %+v, want 5 examined, a b d e deleted", result)
	}
	want := now.Add(-90 * 24 * time.Hour)
	for _, cutoff := range store.cutoffs {
		if !cutoff.Equal(want) {
			t.Fatalf("cutoff %s, want %s on every page", cutoff, want)
		}
	}
	if store.checkpoints != 3 {
		t.Fatalf("checkpoints = %d, want one per page that erased (3)", store.checkpoints)
	}
}

func TestInactiveSweepIsANoOpWithoutRetention(t *testing.T) {
	store := &fakeInactiveStore{ids: []string{"a"}}
	result, err := newFakeInactiveSweep(store, 0, time.Now()).Run(context.Background(), 0)
	if err != nil || result.Examined != 0 || len(store.cutoffs) != 0 || len(store.deleted) != 0 {
		t.Fatalf("zero retention ran: result %+v, err %v, lists %d, deleted %v", result, err, len(store.cutoffs), store.deleted)
	}
}

func TestInactiveSweepStopsOnADeleteErrorAfterCheckpointing(t *testing.T) {
	boom := errors.New("disk full")
	store := &fakeInactiveStore{ids: []string{"a", "b", "c"}, deleteErrs: map[string]error{"b": boom}}
	result, err := newFakeInactiveSweep(store, 90*24*time.Hour, time.Now()).Run(context.Background(), 0)
	if !errors.Is(err, boom) {
		t.Fatalf("run error = %v, want the delete error", err)
	}
	if !slices.Equal(store.deleted, []string{"a"}) || result.Deleted != 1 {
		t.Fatalf("deleted %v (result %+v), want only a before the failure", store.deleted, result)
	}
	if store.checkpoints != 1 {
		t.Fatalf("checkpoints = %d, want 1 for the erase before the failure", store.checkpoints)
	}
}

func TestInactiveSweepSurfacesListAndContextErrors(t *testing.T) {
	boom := errors.New("no table")
	store := &fakeInactiveStore{listErr: boom}
	if _, err := newFakeInactiveSweep(store, 90*24*time.Hour, time.Now()).Run(context.Background(), 0); !errors.Is(err, boom) {
		t.Fatalf("list error = %v, want %v", err, boom)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	store = &fakeInactiveStore{ids: []string{"a"}}
	if _, err := newFakeInactiveSweep(store, 90*24*time.Hour, time.Now()).Run(ctx, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled run error = %v, want context.Canceled", err)
	}
	if len(store.deleted) != 0 {
		t.Fatalf("canceled run deleted %v", store.deleted)
	}
}

func TestNewInactiveAccountSweepServiceKeepsItsRetention(t *testing.T) {
	s := NewInactiveAccountSweepService(nil, 48*time.Hour)
	if s.retention != 48*time.Hour || s.now == nil {
		t.Fatalf("service = %+v, want retention 48h and a clock", s)
	}
}
