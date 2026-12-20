package services

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
)

// InactiveAccountSweepResult reports one InactiveAccountSweepService run.
// DeletedAccountIDs carries account ids only, never any other field.
// DormancyCredited is true when the run found a gap since the previous sweep
// (none ever, or more than db.InactiveSweepMaxGap) and restarted every
// self-hosted account's count instead of erasing anything.
type InactiveAccountSweepResult struct {
	Examined          int
	Deleted           int
	DeletedAccountIDs []string
	DormancyCredited  bool
}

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
// the start so the run ends. A delete error other than "no longer eligible"
// stops the run; the next run retries. The WAL is checkpointed once per page
// that erased anything.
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

	after := ""
	for {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		page, err := s.store.ListInactiveSelfHostedAccountIDs(ctx, cutoff, after, limit)
		if err != nil {
			return result, fmt.Errorf("list inactive account candidates: %w", err)
		}

		erased := false
		for _, accountID := range page {
			result.Examined++
			err := s.store.DeleteInactiveSelfHostedAccount(ctx, accountID, cutoff)
			if errors.Is(err, db.ErrNotFound) {
				continue
			}
			if err != nil {
				if erased {
					s.store.CheckpointAfterErase(context.WithoutCancel(ctx))
				}
				return result, fmt.Errorf("delete inactive account: %w", err)
			}
			erased = true
			result.Deleted++
			result.DeletedAccountIDs = append(result.DeletedAccountIDs, accountID)
		}
		if erased {
			s.store.CheckpointAfterErase(context.WithoutCancel(ctx))
		}

		if len(page) < limit {
			return result, nil
		}
		after = page[len(page)-1]
	}
}
