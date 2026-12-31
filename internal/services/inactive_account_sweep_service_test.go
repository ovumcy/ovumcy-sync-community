package services

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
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

	credited    bool
	creditErr   error
	creditCalls []time.Time
}

func (f *fakeInactiveStore) CreditInactiveSweepGap(_ context.Context, now time.Time) (bool, error) {
	f.creditCalls = append(f.creditCalls, now)
	return f.credited, f.creditErr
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

func TestInactiveSweepSkipsAnAccountItCannotErase(t *testing.T) {
	boom := errors.New("damaged page")
	store := &fakeInactiveStore{ids: []string{"a", "b", "c", "d"}, deleteErrs: map[string]error{"b": boom}}
	result, err := newFakeInactiveSweep(store, 90*24*time.Hour, time.Now()).Run(context.Background(), 2)
	if !errors.Is(err, boom) || errors.Is(err, ErrInactiveSweepAborted) {
		t.Fatalf("run error = %v, want the delete error and no abort", err)
	}
	if !slices.Equal(store.deleted, []string{"a", "c", "d"}) || result.Deleted != 3 || result.Examined != 4 {
		t.Fatalf("deleted %v (result %+v), want every account but b", store.deleted, result)
	}
	if !slices.Equal(result.SkippedAccountIDs, []string{"b"}) {
		t.Fatalf("skipped = %v, want b", result.SkippedAccountIDs)
	}
	if store.checkpoints != 2 {
		t.Fatalf("checkpoints = %d, want one per page that erased (2)", store.checkpoints)
	}
}

func TestInactiveSweepAbortsWhenTheStoreKeepsFailing(t *testing.T) {
	full := errors.New("disk full")
	rowFault := errors.New("constraint failed")
	store := &fakeInactiveStore{
		ids: []string{"a", "b", "c", "d", "e", "f", "g", "h"},
		deleteErrs: map[string]error{
			"b": full, "c": full, "d": rowFault, "e": full, "f": full, "g": full,
		},
	}
	result, err := newFakeInactiveSweep(store, 90*24*time.Hour, time.Now()).Run(context.Background(), 0)
	if !errors.Is(err, ErrInactiveSweepAborted) || !errors.Is(err, full) {
		t.Fatalf("run error = %v, want an abort that names the store fault", err)
	}
	if !slices.Equal(store.deleted, []string{"a"}) || result.Examined != 7 {
		t.Fatalf("deleted %v (result %+v), want the run to end at g", store.deleted, result)
	}
	if store.checkpoints != 1 {
		t.Fatalf("checkpoints = %d, want 1 for the erase before the failures", store.checkpoints)
	}
}

func TestInactiveSweepFailureStreakResetsAndRowFaultsNeverAbort(t *testing.T) {
	full := errors.New("disk full")
	rowFault := errors.New("constraint failed")
	store := &fakeInactiveStore{
		ids: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q"},
		deleteErrs: map[string]error{
			"a": rowFault, "b": rowFault, "c": rowFault, "d": rowFault, "e": rowFault, "f": rowFault,
			"g": full, "h": full, "i": full, "j": full, // k is erased
			"l": full, "m": full, "n": db.ErrNotFound,
			"o": full, "p": full,
		},
	}
	result, err := newFakeInactiveSweep(store, 90*24*time.Hour, time.Now()).Run(context.Background(), 0)
	if errors.Is(err, ErrInactiveSweepAborted) || !errors.Is(err, full) || !errors.Is(err, rowFault) {
		t.Fatalf("run error = %v, want both faults and no abort", err)
	}
	if !slices.Equal(store.deleted, []string{"k", "q"}) || len(result.SkippedAccountIDs) != 14 {
		t.Fatalf("deleted %v (result %+v), want k and q", store.deleted, result)
	}
}

// cancelingInactiveStore cancels the run from inside a delete: with an error
// (the delete was cut short) or after it succeeded.
type cancelingInactiveStore struct {
	fakeInactiveStore
	cancel context.CancelFunc
}

func (c *cancelingInactiveStore) DeleteInactiveSelfHostedAccount(ctx context.Context, accountID string, cutoff time.Time) error {
	c.cancel()
	return c.fakeInactiveStore.DeleteInactiveSelfHostedAccount(ctx, accountID, cutoff)
}

func TestInactiveSweepStopsWhenCanceledDuringADelete(t *testing.T) {
	for name, tc := range map[string]struct {
		deleteErrs map[string]error
		deleted    int
	}{
		"the delete is cut short": {deleteErrs: map[string]error{"a": context.Canceled}},
		"the delete had finished": {deleted: 1},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			store := &cancelingInactiveStore{
				fakeInactiveStore: fakeInactiveStore{ids: []string{"a", "b"}, deleteErrs: tc.deleteErrs},
				cancel:            cancel,
			}
			service := &InactiveAccountSweepService{store: store, now: time.Now, retention: 90 * 24 * time.Hour}
			result, err := service.Run(ctx, 0)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("run error = %v, want context.Canceled", err)
			}
			if result.Examined != 1 || result.Deleted != tc.deleted || len(result.SkippedAccountIDs) != 0 {
				t.Fatalf("result = %+v, want one account examined, %d deleted, none named as skipped", result, tc.deleted)
			}
		})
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

// A run the store reports as having credited a gap erases nothing and does not
// list: the accounts' counts restart at this run.
func TestInactiveSweepErasesNothingOnARunThatCreditedAGap(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	store := &fakeInactiveStore{ids: []string{"a", "b"}, credited: true}
	result, err := newFakeInactiveSweep(store, 90*24*time.Hour, now).Run(context.Background(), 0)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !result.DormancyCredited || result.Examined != 0 || result.Deleted != 0 {
		t.Fatalf("result = %+v, want only DormancyCredited", result)
	}
	if len(store.cutoffs) != 0 || len(store.deleted) != 0 || store.checkpoints != 0 {
		t.Fatalf("a credited run listed %d times, deleted %v, checkpointed %d", len(store.cutoffs), store.deleted, store.checkpoints)
	}
	if len(store.creditCalls) != 1 || !store.creditCalls[0].Equal(now) {
		t.Fatalf("credit calls = %v, want one at %s", store.creditCalls, now)
	}
}

// A store error from the heartbeat step stops the run before any listing, and
// a zero retention never touches the heartbeat.
func TestInactiveSweepStopsWhenTheHeartbeatFails(t *testing.T) {
	boom := errors.New("heartbeat unavailable")
	store := &fakeInactiveStore{ids: []string{"a"}, creditErr: boom}
	result, err := newFakeInactiveSweep(store, 90*24*time.Hour, time.Now()).Run(context.Background(), 0)
	if !errors.Is(err, boom) {
		t.Fatalf("run error = %v, want the heartbeat error", err)
	}
	if result.DormancyCredited || len(store.cutoffs) != 0 || len(store.deleted) != 0 {
		t.Fatalf("run went on after a heartbeat error: result %+v, lists %d, deleted %v", result, len(store.cutoffs), store.deleted)
	}

	off := &fakeInactiveStore{credited: true}
	if _, err := newFakeInactiveSweep(off, 0, time.Now()).Run(context.Background(), 0); err != nil || len(off.creditCalls) != 0 {
		t.Fatalf("zero retention touched the heartbeat: %d calls, err %v", len(off.creditCalls), err)
	}
}

// TestInactiveSweepRetentionClockCountsOnlyWhileTheSweepRuns drives the
// service over a real store and a controlled clock: the first run ever erases
// nothing, daily runs erase an account only once it has been idle past the
// retention, and a long outage restarts every account's count from the first
// run after it, so the sweep after the outage erases nobody either.
func TestInactiveSweepRetentionClockCountsOnlyWhileTheSweepRuns(t *testing.T) {
	ctx := context.Background()
	const retention = 90 * 24 * time.Hour
	day := 24 * time.Hour
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	created := t0.Add(-400 * day)

	accountsLeft := func(store *db.Store) map[string]bool {
		t.Helper()
		left := map[string]bool{}
		for _, id := range []string{"idle-self-hosted", "idle-managed"} {
			if _, err := store.FindAccountByID(ctx, id); err == nil {
				left[id] = true
			} else if !errors.Is(err, db.ErrNotFound) {
				t.Fatalf("read account %s: %v", id, err)
			}
		}
		return left
	}
	seed := func(store *db.Store) {
		t.Helper()
		for id, mode := range map[string]string{"idle-self-hosted": "self_hosted", "idle-managed": "managed"} {
			if _, err := store.CreateAccount(ctx, models.Account{
				ID: id, Login: id + "@example.com", PasswordHash: "hash", Mode: mode, CreatedAt: created,
			}); err != nil {
				t.Fatalf("create %s: %v", id, err)
			}
		}
	}
	runAt := func(service *InactiveAccountSweepService, clock *time.Time, at time.Time) InactiveAccountSweepResult {
		t.Helper()
		*clock = at
		result, err := service.Run(ctx, 0)
		if err != nil {
			t.Fatalf("run at %s: %v", at, err)
		}
		return result
	}

	store := openTestStore(t)
	seed(store)
	clock := t0
	service := NewInactiveAccountSweepService(store, retention)
	service.now = func() time.Time { return clock }

	if result := runAt(service, &clock, t0); !result.DormancyCredited || result.Deleted != 0 {
		t.Fatalf("first run ever = %+v, want a credited run that erases nothing", result)
	}
	if got := accountsLeft(store); !got["idle-self-hosted"] || !got["idle-managed"] {
		t.Fatalf("accounts after the first run = %v, want both kept", got)
	}

	// Daily runs: the account counts idle from the first run (t0), so it is
	// kept through day 90 and erased on day 91.
	for d := 1; d <= 90; d++ {
		if result := runAt(service, &clock, t0.Add(time.Duration(d)*day)); result.DormancyCredited || result.Deleted != 0 {
			t.Fatalf("day %d = %+v, want a plain run that erases nothing", d, result)
		}
	}
	result := runAt(service, &clock, t0.Add(91*day))
	if result.Deleted != 1 || len(result.DeletedAccountIDs) != 1 || result.DeletedAccountIDs[0] != "idle-self-hosted" {
		t.Fatalf("day 91 = %+v, want the idle self-hosted account erased", result)
	}
	if got := accountsLeft(store); got["idle-self-hosted"] || !got["idle-managed"] {
		t.Fatalf("accounts after day 91 = %v, want only the managed one left", got)
	}

	// A second server: the same two accounts, runs for 30 days, then 120 days
	// of silence. The run after the silence restarts the count; the one after
	// it, a day later, erases nobody; the erase comes 91 days after the
	// restart.
	store = openTestStore(t)
	seed(store)
	service = NewInactiveAccountSweepService(store, retention)
	service.now = func() time.Time { return clock }
	runAt(service, &clock, t0)
	for d := 1; d <= 30; d++ {
		runAt(service, &clock, t0.Add(time.Duration(d)*day))
	}
	back := t0.Add(150 * day)
	if result := runAt(service, &clock, back); !result.DormancyCredited || result.Deleted != 0 {
		t.Fatalf("first run after the outage = %+v, want a credited run that erases nothing", result)
	}
	if result := runAt(service, &clock, back.Add(day)); result.DormancyCredited || result.Deleted != 0 {
		t.Fatalf("second run after the outage = %+v, want a plain run that erases nothing", result)
	}
	for d := 2; d <= 90; d++ {
		if result := runAt(service, &clock, back.Add(time.Duration(d)*day)); result.Deleted != 0 {
			t.Fatalf("day %d after the outage erased %v", d, result.DeletedAccountIDs)
		}
	}
	if result := runAt(service, &clock, back.Add(91*day)); result.Deleted != 1 {
		t.Fatalf("day 91 after the outage = %+v, want the idle account erased", result)
	}
}

func TestNewInactiveAccountSweepServiceKeepsItsRetention(t *testing.T) {
	s := NewInactiveAccountSweepService(nil, 48*time.Hour)
	if s.retention != 48*time.Hour || s.now == nil {
		t.Fatalf("service = %+v, want retention 48h and a clock", s)
	}
}
