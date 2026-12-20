-- The newest instant an account was seen in use (a session minted or used),
-- read only by the optional inactive self-hosted account retention sweep
-- (INACTIVE_ACCOUNT_RETENTION). It is kept on the account row because the
-- sessions that carried the same instant are deleted once they expire.
-- Existing accounts start at the upgrade instant, so an upgrade never makes
-- an account look older than it is; a NULL (an account created before its
-- first use) falls back to created_at in the sweep.
ALTER TABLE accounts ADD COLUMN last_active_at TEXT;

UPDATE accounts SET last_active_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now');
