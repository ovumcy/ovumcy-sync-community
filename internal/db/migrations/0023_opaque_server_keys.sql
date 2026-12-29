-- The server's own state for sign-in with OPAQUE (RFC 9807). No account table
-- changes: an account's registration record takes the place of the bcrypt hash
-- in accounts.password_hash and pending_password_resets.new_password_hash, as
-- text that starts with "opaque1$" and names the key set it was made under.
--
-- opaque_server_keys holds one row per key set, the newest with the highest
-- seq. keys is the base64 of the OPRF seed, the server's private key and the
-- record that answers for names without an account; with sealed = 1 it is
-- encrypted under FIELD_ENCRYPTION_KEY and bound to key_id. key_id is random,
-- so a set that is gone never gives its name to a later one.
CREATE TABLE opaque_server_keys (
  seq INTEGER PRIMARY KEY,
  key_id TEXT NOT NULL UNIQUE,
  sealed INTEGER NOT NULL CHECK(sealed IN (0, 1)),
  keys TEXT NOT NULL
);

-- opaque_used_tickets makes a proof of the password work once. The row names no
-- account, its time is a full hour, and the table has no rowid, which would
-- number the proofs of all accounts in the order they came in.
CREATE TABLE opaque_used_tickets (
  ticket_id BLOB NOT NULL PRIMARY KEY CHECK(length(ticket_id) = 16),
  expires_unix INTEGER NOT NULL
) WITHOUT ROWID;
