-- The header log of an account with a signed device registry: one record per
-- stored backup, so a device can check every link between the backup it last
-- saw and the newest one. A record is the backup's public header (86 bytes),
-- its nonce (24), the SHA-256 of its ciphertext (32) and the author's signature
-- (64), all of it bytes the backup itself carries or hashes to. counter repeats
-- the header's own for the lookup and equals the backup's generation.
--
-- The log starts with the first backup stored after this migration. It keeps
-- the newest records only; a start-over and an account erase remove them all.
--
-- There is no time column, and the table has no rowid: a rowid would number the
-- backups of all accounts in the order they came in.
CREATE TABLE backup_headers (
  account_id TEXT NOT NULL,
  counter INTEGER NOT NULL,
  record BLOB NOT NULL CHECK(length(record) = 206),
  PRIMARY KEY(account_id, counter),
  FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
) WITHOUT ROWID;
