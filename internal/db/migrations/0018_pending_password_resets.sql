-- Delayed recovery-code resets of TOTP-enrolled accounts. A reset that
-- arrives without a current TOTP code does not touch the account: the new
-- password hash and the new recovery-code hash wait here until effective_at,
-- and a sign-in, a forgot-password or the cancel route judges the row then.
-- posture_digest is a SHA-256 over the account's password hash, recovery-code
-- hash and TOTP ciphertext at request time; any credential change since moves
-- it and voids the row instead of applying it. One row per account: a newer
-- request replaces the older and restarts the clock. Hashes and timestamps
-- only, never a password, a code or a token. Dropping the table undoes it.
CREATE TABLE IF NOT EXISTS pending_password_resets (
  account_id TEXT PRIMARY KEY,
  new_password_hash TEXT NOT NULL,
  new_recovery_code_hash TEXT NOT NULL,
  posture_digest TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  effective_at TEXT NOT NULL,
  FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
