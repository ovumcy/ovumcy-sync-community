# Data Handling

This page lists what the SQLite database holds, how sensitive each table is, and how rows leave it.
The schema is defined by the forward-only migrations in `internal/db/migrations/`. Related:
[threat-model.md](threat-model.md), [logging.md](logging.md),
[backup-restore.md](../backup-restore.md).

Sensitivity classes used below:

- **Identity**: names or links a person to an account.
- **Credential**: material that authenticates or recovers an account.
- **Metadata**: usage facts about an account.
- **Ciphertext**: opaque client-encrypted content.

What each class owes, wherever a copy of it sits (the live database, a backup, a snapshot):

- **Identity**: readable only by the operator and the account's own sessions; never written to
  logs, and a backup holding it is access-controlled like the database.
- **Credential**: stored only as a hash or AEAD ciphertext, never as plaintext; the keys that open
  it (`FIELD_ENCRYPTION_KEY`) live in a separate secret store, never in the database or its backup.
  One exception: on a server without `FIELD_ENCRYPTION_KEY` the server's own sign-in keys
  (`opaque_server_keys`) are stored readable, and every start warns about it.
- **Metadata**: scoped to the account in every query and kept off logs and metrics labels; it is
  linkable usage data, so it is protected like identity.
- **Ciphertext**: stored and returned byte for byte; the server holds no key for it, and a backup
  of it is as sensitive as the live rows.

The server never stores cycle dates, symptoms, notes, recovery phrases, client master keys or
decrypted payloads.

## Tables

| Table | Columns | Class | Notes |
| --- | --- | --- | --- |
| `accounts` | `id`, `login`, `created_at`, `mode`, `premium_active`, `lapsed_at`, `entitlement_signal_as_of`, `sessions_revoked_as_of`, `bridge_state_writes`, `last_active_at` | Identity, metadata | `login` is the only user-chosen identifier; `mode` is `self_hosted` or `managed`; `lapsed_at`, `entitlement_signal_as_of` (the ordering point of the newest bridge lapse/reactivation signal) and `sessions_revoked_as_of` (the managed service's instant of its newest stamped session revoke, in Unix nanoseconds) and `bridge_state_writes` (the managed service issues state permissions, so the account can use sync protocol 2) are set only for managed accounts; `last_active_at` is the newest sign-in or authenticated request, to the hour, read only by the optional inactive-account retention |
| `accounts` | `password_hash`, `recovery_code_hash` | Credential | bcrypt, cost 12; an empty recovery hash means no recovery code |
| `accounts` | `totp_secret_encrypted`, `totp_enabled`, `totp_last_used_step` | Credential | Secret is AES-256-GCM under `FIELD_ENCRYPTION_KEY`, AAD bound to the account; the last used step blocks replay |
| `sessions` | `id`, `account_id`, `token_hash`, `created_at`, `last_seen_at`, `expires_at`, `device_id`, `expected_phrase_fingerprint_hex` | Credential (hash), metadata | Token stored as SHA-256 only; `device_id` is the device the session first attached (NULL until then); `expected_phrase_fingerprint_hex` is the one-way recovery-phrase tag a managed session was minted with (NULL when none was sent and always for a self-hosted session), never the phrase |
| `devices` | `account_id`, `device_id`, `device_label`, `created_at`, `last_seen_at` | Metadata | The label is client-supplied text; clients should not put personal data in it. An account with a signed device registry gets none: an attach stores an empty label there, and its next attach, backup, state write or managed sign-in clears those left from before |
| `encrypted_blobs` | `account_id`, `schema_version`, `generation`, `checksum_sha256`, `ciphertext`, `ciphertext_size`, `created_at`, `updated_at` | Ciphertext, metadata | One row per account; the checksum and size are visible to the operator |
| `recovery_key_packages` | `account_id`, `algorithm`, `kdf`, `mnemonic_word_count`, `wrap_nonce_hex`, `wrapped_master_key_hex`, `phrase_fingerprint_hex`, `updated_at` | Ciphertext, credential | Wrapped master key; the phrase is not stored |
| `device_registry_entries` | `account_id`, `seq`, `epoch`, `entry_hash`, `sig`, `cosig`, `body` | Metadata, ciphertext | The signed device registry of sync protocol 2, append-only: `body` is the exact signed bytes and lists device ids, public keys, removed ids and encrypted device names. No timestamps. A start-over replaces the whole registry |
| `epoch_key_deliveries` | `account_id`, `recipient_id`, `epoch`, `sig`, `body` | Ciphertext, metadata | The current backup key sealed to one listed device; a new epoch replaces the rows |
| `recovery_packages_v2` | `account_id`, `recovery_key_id`, `epoch`, `sig`, `body` | Ciphertext, metadata | The current backup key sealed to the recovery phrase's public key; `recovery_key_id` is a one-way tag of that public key |
| `backup_headers` | `account_id`, `counter`, `record` | Metadata | One 206-byte record for each of the account's newest 1,024 protocol 2 backups: the public header (scope, epoch, counter, registry position, link to the backup before, author's device id), the nonce, the SHA-256 of the ciphertext and the author's signature. No timestamps and no row numbers, so it does not say when a backup was made. A start-over begins a new list |
| `managed_expected_entries` | `account_id`, `seq`, `entry_hash`, `named_as_of` | Metadata | Managed accounts only: the newest registry entry the managed service remembers, while the stored registry lacks it |
| `replaced_registry_entries` | `account_id`, `entry_hash` | Metadata | Managed accounts only: hashes of the entries a start-over replaced |
| `managed_state_permissions` | `account_id`, `token_hash`, `operation`, `recovery_key_id`, `valid_until` | Credential (hash) | Managed accounts only: one permission for one phrase change or start-over, valid for 10 minutes and single-use; the token is stored as SHA-256 only |
| `password_reset_tokens` | `account_id`, `token_hash`, `created_at`, `expires_at`, `consumed_at` | Credential (hash) | One row per account; token valid for 30 minutes and single-use |
| `totp_challenges` | `challenge_id_hash`, `account_id`, `created_at`, `expires_at`, `failed_attempts` | Credential (hash) | Valid for 5 minutes, locked after 5 failed attempts |
| `managed_revoke_tombstones` | `account_id`, `revoked_as_of` | Metadata | Managed accounts only: the newest stamped bridge revoke for an id that had no account row when the revoke arrived (kept after the first mint creates it) or whose account was erased, so a mint authorized before it issues no session |
| `totp_failure_windows` | `account_id`, `window_started_unix`, `failed_attempts` | Metadata | One row per account (the pending enrollment secret's lifetime guess count); cleared by an enrollment start or a completed enrollment |
| `inactive_sweep_heartbeat` | `id`, `seen_at` | Metadata | One row, no account reference: the instant the optional inactive-account retention last ran, so a gap of more than 72 hours (server off, clock jump, a restored backup, the setting just enabled) restarts every self-hosted account's count instead of erasing it. Not erased with any account |
| `pending_password_resets` | `account_id`, `new_password_hash`, `new_recovery_code_hash`, `posture_digest`, `requested_at`, `effective_at` | Credential (hash), metadata | One row per account: a recovery-code reset of an account with TOTP, held until `effective_at`. The new password and recovery code are bcrypt hashes; `posture_digest` is a SHA-256 over the credentials the account had at the request |
| `opaque_server_keys` | `seq`, `key_id`, `sealed`, `keys` | Credential | The server's own keys for sign-in with OPAQUE (RFC 9807), no account reference: one row per key set, made at the first start. `keys` is AES-256-GCM under `FIELD_ENCRYPTION_KEY`, AAD bound to `seq` and `key_id`; without that variable it is readable (`sealed` is 0). No app signs in with OPAQUE yet |
| `opaque_used_tickets` | `ticket_id`, `expires_unix` | Metadata | Random ids of used password proofs, so that one works once. No account reference and no row numbers; the time is a full hour. Empty until an app signs in with OPAQUE |
| `schema_migrations` | `version`, `applied_at` | Metadata | The migrations this database has and when each ran; no account reference |

No column holds a client address, a user agent or another trait of the network or the browser a
request came from. A test compares the schema with a fixed list of columns and with this table, so a
new column fails the build until both name it.

## Retention and deletion

| Data | Leaves the database when |
| --- | --- |
| Everything for an account | The account is deleted: one transaction removes rows from `sessions`, `devices`, `encrypted_blobs`, `recovery_key_packages`, `device_registry_entries`, `epoch_key_deliveries`, `recovery_packages_v2`, `backup_headers`, `managed_expected_entries`, `replaced_registry_entries`, `managed_state_permissions`, `password_reset_tokens`, `pending_password_resets`, `totp_challenges`, `totp_failure_windows` and `managed_revoke_tombstones`, then the `accounts` row. A managed account with a stamped revoke keeps one row: a `managed_revoke_tombstones` row with its id and the newest revoke time, so a stale managed sign-in cannot recreate it. `DELETE /account` (`Store.DeleteAccountForSession`), the managed-bridge purge (`Store.DeleteManagedAccount`) and the lapsed-account sweep (`Store.DeleteLapsedManagedAccount`) all clear the same table list (`accountChildTables`, `internal/db/repositories.go`) |
| A managed account on bridge request | `DELETE /managed/accounts/{account_id}` behind the managed-bridge token purges the account |
| A single session | Logout, a password change (every other session), or a recovery-based reset |
| Managed revoke tombstones | The expired-rows sweep removes a tombstone stamped more than 30 days ago: a managed sign-in authorized that long ago is refused anyway, so the row orders nothing |
| Expired sessions, reset tokens, TOTP challenges | The expired-rows sweep removes rows past `expires_at`. Interval `EXPIRED_ROWS_SWEEP_INTERVAL` (default 24 h; the in-process sweep can be disabled), batch size `EXPIRED_ROWS_SWEEP_LIMIT` (0 uses the built-in default); each run repeats batches until every expired row is gone. Expiry is already enforced at use time, so an expired row is unusable before it is erased |
| Used password proofs | The expired-rows sweep removes a row of `opaque_used_tickets` once the proof expired one to two hours ago |
| The server's sign-in keys | Never by themselves. `replace-sign-in-keys -confirm -delete-lost` deletes the sets that `FIELD_ENCRYPTION_KEY` no longer opens |
| A held password reset | The first sign-in or forgot-password after `effective_at` applies it, the owner cancels it, or a newer reset replaces it. A credential change in between voids it; the row then goes at the next of these steps |
| State permissions | The write that uses one deletes it; a newer one replaces it; a session revoke or lapse over the bridge deletes it. An expired one is refused, and deleted when the bridge next issues a permission to any account |
| An expected registry entry | A write brings the registry back, or a permitted start-over replaces it. The hashes of replaced entries stay until the account is deleted |
| A managed account whose entitlement lapsed | The lapse sweep deletes it once `lapsed_at` is older than `LAPSED_ACCOUNT_GRACE_PERIOD` (default 60 days). Interval `LAPSED_ACCOUNT_SWEEP_INTERVAL` (default 24 h), batch size `LAPSED_ACCOUNT_SWEEP_LIMIT`. Sync access is revoked immediately at lapse; only the data is kept for the grace period. Only a reactivation signal newer than the lapse clears `lapsed_at`; a session mint never does. The same purge can be run by hand with the `purge-lapsed-accounts` command. Self-hosted accounts are never swept |
| A device record | The user removes the device, or the account is deleted |
| A backup header | 1,024 newer backups were stored, a start-over, or the account is deleted |

The sweeps are enabled by default in the server process. Rows with no expiry (`devices`,
`encrypted_blobs`, `recovery_key_packages`, `device_registry_entries`, `epoch_key_deliveries`,
`recovery_packages_v2`) stay until the account is deleted. Self-hosted
accounts have no automatic retention limit unless the operator sets `INACTIVE_ACCOUNT_RETENTION`
(off by default, at least `720h` when set): a self-hosted account then is erased, with every row
it owns, once it has gone that long without a sign-in, an authenticated request, or a device,
blob or recovery-key write. The server checks once a day, and re-checks each account inside its
erase transaction, so an account used in the meantime is kept. An account it cannot erase is
skipped, named in the log by its id and tried again the next day; the others are still erased,
unless five erases in a row fail for a cause in the database itself. The count only runs while the
sweep runs: when more than 72 hours passed since its previous run (the server was off, its clock
jumped forward, a backup was restored, or the setting was just enabled), that run restarts every
self-hosted account's count from itself and erases nothing, so enabling the setting never erases
on its first run. Managed accounts are never affected by it.

## Backups outlive erasure

Account deletion and the sweeps act on the live database only. Any earlier copy, whether a file
backup, a `VACUUM INTO` snapshot, a volume snapshot or a copy held by a hosting provider, still
contains the deleted rows until that copy is destroyed. The same applies to the write-ahead log
files next to the database until they are checkpointed. The server sets `secure_delete`, so freed
pages in the main file are zeroed, but a deleted row can still sit in the `-wal` file until a
checkpoint folds it back. The server truncates the WAL after each account erasure (the
lapsed-account sweep once per page of erased accounts), after it cleared device labels, after it
rewrote its sign-in keys and on a clean shutdown; a checkpoint that a concurrent reader blocks leaves those pages until the next one.

For operators:

- Give backups a fixed retention and rotate them on schedule, so a deleted account leaves every copy
  within a known time. Choose the window with the grace period in mind.
- Encrypt backups and restrict access; they hold the same hashes and metadata as the live database.
  `FIELD_ENCRYPTION_KEY` is not in the database, so keep it in a separate secret store and never in
  the database backup: a backup that carries both opens every stored TOTP secret and the server's
  sign-in keys. If the key is lost, every 2FA-enrolled account must re-enroll and the server does not
  start until its sign-in keys are replaced; there is no recovery from the database.
- A backup made while `FIELD_ENCRYPTION_KEY` was not set holds the sign-in keys readable. Once the
  variable is set, destroy those copies.
- After a restore, expect previously deleted accounts to reappear. Re-apply deletions that happened
  after the backup was taken.

The backup and restore steps are in [backup-restore.md](../backup-restore.md).
