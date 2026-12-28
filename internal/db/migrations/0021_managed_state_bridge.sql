-- What the managed bridge says about a managed account's signed registry
-- (migration 0020). All three tables stay empty for self-hosted accounts.
--
-- bridge_state_writes says that the managed service issues the permissions
-- below. While it is 0 the account's POST /sync/state stays closed: its owner
-- would have no way to start over. The latest mint decides, except that an
-- account with a registry keeps it.
ALTER TABLE accounts ADD COLUMN bridge_state_writes INTEGER NOT NULL DEFAULT 0;

-- The newest registry entry the managed service remembers while the stored
-- chain does not contain it (a restored or emptied database). The account then
-- takes only a write after which the chain contains it, or a permitted
-- start-over; either removes the row. named_as_of is the naming mint's
-- authorized_at in Unix nanoseconds.
CREATE TABLE managed_expected_entries (
  account_id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL,
  entry_hash TEXT NOT NULL,
  named_as_of INTEGER NOT NULL,
  FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

-- Hashes of the entries a permitted start-over replaced: a mint that still
-- names one of them asks for nothing.
CREATE TABLE replaced_registry_entries (
  account_id TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  PRIMARY KEY(account_id, entry_hash),
  FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

-- One permission per account for one phrase change or start-over that ends in
-- recovery_key_id. token_hash is the SHA-256 of an opaque token; the token
-- itself is never stored. valid_until is Unix nanoseconds. The write that uses
-- the permission deletes the row in its own transaction.
CREATE TABLE managed_state_permissions (
  account_id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL,
  operation TEXT NOT NULL,
  recovery_key_id TEXT NOT NULL,
  valid_until INTEGER NOT NULL,
  FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
