-- Protocol 2 state of an account: the signed device registry, the epoch key
-- sealed to each listed device, and the epoch key sealed to the recovery key.
-- Every body is stored and returned as the exact bytes a client signed, with
-- its lowercase-hex Ed25519 signatures; seq, epoch, recipient_id and the hash
-- columns repeat values derived from the body, for lookups and compare-and-swap.
-- Nothing here opens a backup without a device's or the phrase's private key.
-- The rows hold no timestamps: the bodies carry none and no reader needs one.
--
-- device_registry_entries is append-only (seq counts from 0 without gaps); only
-- a start-over or an account erase removes rows. cosig is NULL unless the entry
-- changes the recovery keys.
CREATE TABLE device_registry_entries (
  account_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  epoch INTEGER NOT NULL,
  entry_hash TEXT NOT NULL,
  sig TEXT NOT NULL,
  cosig TEXT,
  body BLOB NOT NULL,
  PRIMARY KEY(account_id, seq),
  FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

-- Only deliveries of the current epoch are kept, one per device.
CREATE TABLE epoch_key_deliveries (
  account_id TEXT NOT NULL,
  recipient_id TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  sig TEXT NOT NULL,
  body BLOB NOT NULL,
  PRIMARY KEY(account_id, recipient_id),
  FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

-- recovery_key_id is 32 hex characters, the first 16 bytes of the SHA-256 of
-- the recovery public key. It stands apart from recovery_key_packages, whose
-- 16-character phrase_fingerprint_hex belongs to protocol 1.
CREATE TABLE recovery_packages_v2 (
  account_id TEXT PRIMARY KEY,
  recovery_key_id TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  sig TEXT NOT NULL,
  body BLOB NOT NULL,
  FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
