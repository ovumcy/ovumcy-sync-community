package services

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
)

// InactiveAccountSweepResult reports one InactiveAccountSweepService run.
// DeletedAccountIDs and SkippedAccountIDs carry account ids only, never any
// other field; SkippedAccountIDs names the accounts whose erase failed.
// DormancyCredited is true when the run found a gap since the previous sweep
// (none ever, or more than db.InactiveSweepMaxGap) and restarted every
// self-hosted account's count instead of erasing anything.
type InactiveAccountSweepResult struct {
	Examined          int
	Deleted           int
	DeletedAccountIDs []string
	SkippedAccountIDs []string
	DormancyCredited  bool
}

const maxConsecutiveInactiveDeleteFailures = maxConsecutiveLapsedDeleteFailures

// ErrInactiveSweepAborted is joined into the error Run returns when it stopped
// after maxConsecutiveInactiveDeleteFailures consecutive delete failures.
var ErrInactiveSweepAborted = errors.New("inactive account sweep aborted after repeated delete failures")

type inactiveSweepStore interface {
	CreditInactiveSweepGap(ctx context.Context, now time.Time) (bool, error)
	ListInactiveSelfHostedAccountIDs(ctx context.Context, cutoff time.Time, afterID string, limit int) ([]string, error)
	DeleteInactiveSelfHostedAccount(ctx context.Context, accountID string, cutoff time.Time) error
	CheckpointAfterErase(ctx context.Context)
}

// InactiveAccountSweepService erases self-hosted accounts that have not been
// used for the configured retention (INACTIVE_ACCOUNT_RETENTION). It decides
// nothing about eligibility itself: the store's listing and its in-transaction
// re-check share one predicate, so an account used between the two survives.
// A zero retention turns every run into a no-op.
type InactiveAccountSweepService struct {
	store     inactiveSweepStore
	now       func() time.Time
	retention time.Duration
}

func NewInactiveAccountSweepService(store *db.Store, retention time.Duration) *InactiveAccountSweepService {
	return &InactiveAccountSweepService{
		store:     store,
		now:       time.Now,
		retention: retention,
	}
}

// Run drains every inactive self-hosted account in pages of limit (a
// non-positive limit uses the store's default), against one cutoff fixed at
// the start so the run ends. The WAL is checkpointed once per page that erased
// anything.
//
// An account whose delete fails is skipped, listed in SkippedAccountIDs and
// joined into the returned error; it stays eligible, so the next run retries
// it. The brake is the lapsed-account sweep's: maxConsecutiveInactiveDeleteFailures
// failures in a row that are not row-specific (db.IsRowSpecificFailure) point at
// the store, not at the accounts, and end the run with ErrInactiveSweepAborted.
//
// The retention clock counts only while the sweep is running: the run first
// asks the store to credit a gap (no previous run, or one more than
// db.InactiveSweepMaxGap away: the server was off, its clock jumped, a backup
// was restored, or the setting was just enabled), which restarts every
// self-hosted account's count at this run. A run that credited a gap erases
// nothing. A store error from that step stops the run before any listing.
func (s *InactiveAccountSweepService) Run(ctx context.Context, limit int) (InactiveAccountSweepResult, error) {
	var result InactiveAccountSweepResult
	if s.retention <= 0 {
		return result, nil
	}
	if limit <= 0 {
		limit = db.DefaultInactiveAccountSweepLimit
	}
	now := s.now().UTC()
	credited, err := s.store.CreditInactiveSweepGap(ctx, now)
	if err != nil {
		return result, fmt.Errorf("credit inactive sweep gap: %w", err)
	}
	if credited {
		result.DormancyCredited = true
		return result, nil
	}
	cutoff := now.Add(-s.retention)

	erased := false
	checkpoint := func() {
		if erased {
			s.store.CheckpointAfterErase(context.WithoutCancel(ctx))
			erased = false
		}
	}
	defer checkpoint()

	var deleteErrs []error
	consecutiveFailures := 0
	after := ""
	for {
		if err := ctx.Err(); err != nil {
			return result, errors.Join(append(deleteErrs, err)...)
		}
		page, err := s.store.ListInactiveSelfHostedAccountIDs(ctx, cutoff, after, limit)
		if err != nil {
			return result, errors.Join(append(deleteErrs, fmt.Errorf("list inactive account candidates: %w", err))...)
		}

		for _, accountID := range page {
			if err := ctx.Err(); err != nil {
				return result, errors.Join(append(deleteErrs, err)...)
			}
			result.Examined++
			err := s.store.DeleteInactiveSelfHostedAccount(ctx, accountID, cutoff)
			if errors.Is(err, db.ErrNotFound) {
				consecutiveFailures = 0
				continue
			}
			if err != nil {
				deleteErrs = append(deleteErrs, fmt.Errorf("delete inactive account: %w", err))
				if ctx.Err() != nil {
					// Cut short by the shutdown: nothing is wrong with the account.
					return result, errors.Join(deleteErrs...)
				}
				result.SkippedAccountIDs = append(result.SkippedAccountIDs, accountID)
				if db.IsRowSpecificFailure(err) {
					continue
				}
				consecutiveFailures++
				if consecutiveFailures >= maxConsecutiveInactiveDeleteFailures {
					return result, errors.Join(append(deleteErrs, ErrInactiveSweepAborted)...)
				}
				continue
			}
			consecutiveFailures = 0
			erased = true
			result.Deleted++
			result.DeletedAccountIDs = append(result.DeletedAccountIDs, accountID)
		}
		checkpoint()

		if len(page) < limit {
			return result, errors.Join(deleteErrs...)
		}
		after = page[len(page)-1]
	}
}
