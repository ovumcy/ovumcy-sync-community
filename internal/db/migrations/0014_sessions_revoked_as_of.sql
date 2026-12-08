-- Orders the managed bridge's session revoke against in-flight session
-- mints (POST /managed/accounts/{account_id}/sessions/revoke and
-- POST /managed/session). Holds the as-of instant, in Unix nanoseconds, of
-- the newest revoke the managed service stamped for a managed account; a
-- mint the managed service authorized at or before it inserts no session,
-- so a sign-in authorized before "sign out everywhere" cannot survive it by
-- arriving late. Both instants come from the managed service's clock. NULL
-- until the first stamped revoke; never set for a self-hosted account.
ALTER TABLE accounts ADD COLUMN sessions_revoked_as_of INTEGER;
