package db

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

type sessionsEndedKey struct{}

// WithSessionsEndedObserver returns ctx carrying observe, which a store write
// under that ctx runs after its commit when it dropped a device row or signed
// sessions out on its own account: to make room for a new device, on an
// explicit removal, or to hold the session cap.
func WithSessionsEndedObserver(ctx context.Context, observe func(models.SessionsEnded)) context.Context {
	return context.WithValue(ctx, sessionsEndedKey{}, observe)
}

func noteSessionsEnded(ctx context.Context, ended models.SessionsEnded) {
	if observe, ok := ctx.Value(sessionsEndedKey{}).(func(models.SessionsEnded)); ok {
		observe(ended)
	}
}

// endedSessionWasLiveSQL closes a DELETE for deleteSessions; ?3 is the instant
// and ?4 the idle bound in seconds.
const endedSessionWasLiveSQL = `
RETURNING julianday(expires_at) > julianday(?3)
          AND (?4 <= 0 OR julianday(last_seen_at) + ?4 / 86400.0 > julianday(?3))`

// deleteSessions runs a DELETE on sessions whose RETURNING clause says of each
// row whether it still signed anyone in, and counts those.
func deleteSessions(ctx context.Context, tx *sql.Tx, query string, args ...any) (live int, err error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var wasLive sql.NullBool
		if err := rows.Scan(&wasLive); err != nil {
			return 0, fmt.Errorf("scan ended session: %w", err) // codecov:ignore -- the column is a boolean expression, NULL for an unreadable instant; needs a fake driver.
		}
		if wasLive.Bool {
			live++
		}
	}
	return live, rows.Err()
}
