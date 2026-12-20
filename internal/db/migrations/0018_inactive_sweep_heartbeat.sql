-- One row: the last instant the inactive-account retention sweep ran
-- (INACTIVE_ACCOUNT_RETENTION). When more than 72 hours passed since it (the
-- server was off, the clock jumped, a backup was restored, or the setting was
-- just enabled) the sweep credits every self-hosted account with the run's
-- instant and erases nothing, so the retention clock only counts while the
-- sweep is running. Not an account child table: the row belongs to no account.
CREATE TABLE inactive_sweep_heartbeat (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    seen_at TEXT NOT NULL
);
