-- Remembers a stamped managed session revoke for an account id this server
-- holds no account for yet (POST /managed/accounts/{account_id}/sessions/revoke
-- before the account's first POST /managed/session). Without it the stamp,
-- which lives on the account row, was lost, and a mint the managed service
-- authorized before that revoke created the account and kept its session.
-- revoked_as_of is Unix nanoseconds on the managed service's clock and never
-- moves backwards. Only the managed bridge writes it; rows stay for the
-- account's lifetime so a later mint is still ordered against them.
CREATE TABLE managed_revoke_tombstones (
    account_id TEXT PRIMARY KEY,
    revoked_as_of INTEGER NOT NULL
);
