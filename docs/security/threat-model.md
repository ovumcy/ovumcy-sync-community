# Threat Model

This document describes what `ovumcy-sync-community` protects, from whom, and where each
protection lives in the code. The test-backed claim matrix is in [SECURITY.md](../../SECURITY.md);
this page does not repeat it. Related: [logging.md](logging.md), [data-handling.md](data-handling.md),
[backup-restore.md](../backup-restore.md).

## Zero-knowledge boundary

The server stores ciphertext it cannot open. Clients encrypt the sync payload with a master key that
never leaves the device; the server keeps the blob byte-for-byte (`encrypted_blobs.ciphertext`) and
a wrapped copy of the master key (`recovery_key_packages`), wrapped under a key derived from the
recovery phrase on the client.

An operator with full database access and the server's environment (including `FIELD_ENCRYPTION_KEY`)
**can** learn:

- that an account exists, its login, creation time, mode (`self_hosted` or `managed`), premium flag
  and lapse time;
- device ids, device labels (for an account without a signed device registry), and session creation,
  last-seen and expiry times;
- blob size, schema version, generation, SHA-256 checksum and update times, which reveal how often
  and how much a user syncs;
- whether TOTP is enabled, and the TOTP secret itself (the key is held by the operator, see below);
- the recovery package's algorithm, KDF name, word count and `phrase_fingerprint_hex`;
- from a signed device registry (sync protocol 2): how many devices the
  account has and had, their ids and public keys, which were removed, and how often the devices, the
  phrase and the backup key changed. Device names in it are encrypted.

The same operator **cannot** learn, from the server side alone:

- cycle dates, symptoms, notes or any decrypted payload: no plaintext or payload key exists on the
  server;
- the master key or the recovery phrase: only the wrapped key is stored;
- plaintext passwords or recovery codes: only bcrypt hashes are stored (cost 12,
  `internal/security/password.go`);
- bearer tokens, reset tokens or TOTP challenge ids: only their SHA-256 hashes are stored
  (`internal/security/token.go`).

An operator can, however, modify or delete ciphertext, withhold it, replay an older blob, or mint
sessions by writing rows, which is a weaker guarantee than confidentiality. Integrity of the payload
rests on client-side authenticated encryption, not on the server. The recovery package carries a
fingerprint of the phrase, not the phrase; offline guessing against a stolen package is bounded by
the strength of the phrase and the client KDF, which are client concerns and outside this repository.

The device registry is signed by the account's own devices, so an operator cannot add a device to it
that a client accepts. The checks in `internal/registry` keep a faulty or hostile client from storing
a broken registry; they are not what protects a client from the server. A client verifies every entry
itself, and an operator can still withhold the newest entries or show an older registry. The epoch
keys are sealed with X-Wing, a combined X25519 and ML-KEM-768 method that is an Internet-Draft; its
implementation is in the client, and this server only checks that a listed public key is usable.

For an account with a registry, the rows of `devices` do not say who may read the backup. They tie
sessions to a device, so that removing it ends them. A listed phone may have no row, a row may name a
device the registry does not list, and an operator can write either. Reading the backup takes a key
sealed to a listed device or to the phrase.

## Assets

| Asset | Where it lives | Notes |
| --- | --- | --- |
| Ciphertext blobs | `encrypted_blobs` | Opaque; size capped by `MAX_BLOB_BYTES` (default 16 MiB) |
| Recovery-key packages | `recovery_key_packages` | Wrapped master key, nonce, fingerprint |
| Signed device registry | `device_registry_entries` | Device ids, public keys and encrypted names, with signatures; its integrity rests on the signatures, not on the server |
| Backup headers | `backup_headers` | Which listed device made each of the newest 1,024 backups, and their order, signed by that device; a device checks the links itself. The operator can cut the log short, which a device sees as a gap, but cannot forge a record without a listed device's key |
| Sealed epoch keys | `epoch_key_deliveries`, `recovery_packages_v2` | The backup key sealed to each device and to the recovery phrase's public key; the server holds none of the private keys |
| Account, session, device metadata | `accounts`, `sessions`, `devices` | Linkable usage metadata; a device row serves sessions and is no proof that the device belongs to the account |
| Password and recovery-code hashes | `accounts.password_hash`, `accounts.recovery_code_hash` | bcrypt cost 12 |
| Session, reset, challenge and state permission token hashes | `sessions.token_hash`, `password_reset_tokens.token_hash`, `totp_challenges.challenge_id_hash`, `managed_state_permissions.token_hash` | 32-byte random tokens, SHA-256 at rest |
| TOTP secrets | `accounts.totp_secret_encrypted` | AES-256-GCM, key from `FIELD_ENCRYPTION_KEY` (read also under `FIELD_ENCRYPTION_KEY_PREVIOUS` during a rotation) via HKDF-SHA256, AAD bound to the account id (`internal/security/field_crypto.go`, `internal/services/totp_service.go`) |
| The server's sign-in keys | `opaque_server_keys` | Keys for sign-in with OPAQUE (RFC 9807), made at the first start. AES-256-GCM under `FIELD_ENCRYPTION_KEY`, AAD bound to the key set's id and its place in the order; readable without the variable, with a warning at every start. With them and a copy of the database one can guess passwords of accounts that sign in with OPAQUE offline (`internal/services/sign_in_keys.go`) |
| `FIELD_ENCRYPTION_KEY` | Process environment | Without it, TOTP enrollment is unavailable and an already-enrolled account fails closed at login (503 `totp_not_configured`), never falling back to password-only; loss makes stored TOTP secrets unreadable, and `serve` does not start until the sign-in keys are replaced on purpose |
| `FIELD_ENCRYPTION_KEY_PREVIOUS` | Process environment (or `_FILE`) | Earlier keys, read-only, that stored TOTP secrets may still be encrypted under during a planned rotation; the same secrecy as the current key, and unsuitable after a suspected exposure (re-wrapping does not change the TOTP seed) |
| `MANAGED_BRIDGE_TOKEN` | Process environment | Authorizes the managed bridge routes; unset means the bridge answers 503 |
| `METRICS_BEARER_TOKEN` | Process environment | Required bearer token for the metrics endpoint whenever `METRICS_ENABLED=true` |

## Adversaries

### Network attacker

- Mitigation: the service speaks plain HTTP and expects TLS termination in front of it
  (`docs/self-hosting.md`, `deploy/`). Responses carry `Cache-Control: no-store` and
  `X-Content-Type-Options: nosniff` (`internal/api/server.go`). CORS reflects only origins listed in
  `ALLOWED_ORIGINS`; with `ALLOWED_HOSTS` set (off by default), a request for any other name-based `Host` is
  refused, which closes DNS rebinding; an IP-literal or `localhost` Host always passes. Server read and write timeouts and a 5 s header timeout are set in
  `cmd/ovumcy-sync-community/main.go`; request bodies are bounded with `http.MaxBytesReader`.
- Residual: without TLS at the proxy, bearer tokens and passwords cross the network in clear. Blob
  contents remain ciphertext either way, but metadata and credentials do not.

### Credential stuffer or brute-force client

- Mitigation: a per-IP and per-account fixed-window limiter on auth routes
  (`AUTH_RATE_LIMIT_COUNT`, default 5 per `AUTH_RATE_LIMIT_WINDOW`, default 15 minutes; the sync
  routes have their own `SYNC_RATE_LIMIT_COUNT` / `SYNC_RATE_LIMIT_WINDOW`, default 10 per minute;
  `allowAuthRequest*` in `internal/api/server.go`, `internal/security/rate_limiter.go`). Passwords
  need at least 12 runes. bcrypt cost 12 slows offline guessing. Login timing is equalized between
  known and unknown accounts (`internal/services/auth_service_timing.go`). A TOTP challenge is
  single-use, lives 5 minutes and dies after 5 failed attempts; a used TOTP step cannot be replayed
  (`internal/services/totp_service.go`). Recovery codes carry 128 bits of entropy.
- Residual: the limiter is in-process memory, so it resets on restart and is not shared across
  replicas. Behind a proxy that is not listed in `TRUSTED_PROXY_CIDRS`, every client shares the
  proxy's address and limiter bucket.

### Stolen bearer token

- Mitigation: tokens are random, stored only as hashes, expire after `SESSION_TTL` (default 720 h)
  or after `SESSION_IDLE_TTL` without use (default 336 h), and are revoked on logout. A password change revokes every session except the current one
  (`DeleteSessionsForAccountExcept`). A recovery-based reset revokes sessions. Each sign-in past
  `MAX_SESSIONS_PER_ACCOUNT` revokes the account's oldest-created sessions, which bounds how many
  sessions an account accumulates; it is not a revocation lever for a stolen token, which survives
  as long as newer sign-ins stay under the cap. Devices can be listed
  and removed. Expired rows are erased by the sweep. Every start of `serve` ends the sessions and
  state permissions of managed accounts (`Store.EndManagedSessions`), so a database restored from a
  backup does not bring them back; for self-hosted accounts the restore runbook ends them.
- Residual: a stolen token is valid until expiry or revocation. A session binds to the first device
  it attaches and cannot attach another, so removing that device revokes it; but the device id is
  client-asserted, so a holder replaying the token under the same id is indistinguishable, and a
  session that never attached is cut off only by an account-wide revocation (password change or
  reset, TOTP enable or disable). A holder can read that account's blob and, while the account has no
  signed device registry, overwrite it. With a registry, a blob is stored only when its envelope is
  signed by a listed device, so the token alone no longer overwrites the backup, and replacing the
  registry takes the password (and TOTP code), or on a managed account a one-time permission from
  the managed service (none is needed to bring back, signed by a listed device, the registry that
  service remembers and this server lost). On an account that has stored nothing yet, a holder
  can store a registry of their own; the owner replaces it with a start-over (SECURITY.md).

### Other account holder (IDOR)

- Mitigation: every data route resolves the account from the session and passes that account id to
  the store; blob, device and recovery-package rows are keyed by it and no route takes a foreign
  account id from the caller. Managed routes take an account id only behind the bridge token. TOTP
  ciphertext is bound to its account id through AAD, so a secret copied between rows does not decrypt.
- Residual: correctness depends on each handler using the session's account id; this is covered by
  tests rather than by a structural barrier.

### Malicious operator or database theft

- Mitigation: see the zero-knowledge boundary above. A stolen database alone yields metadata,
  hashes and ciphertext. TOTP secrets and the server's sign-in keys additionally need
  `FIELD_ENCRYPTION_KEY`, which is not stored in the database.
- Residual: an attacker with the database and the key reads TOTP secrets and the sign-in keys. On a
  server without the key the sign-in keys are readable in the database itself. An operator can deny
  service, delete or roll back blobs, and observe sync timing and size. Backups outlive account
  deletion (see [data-handling.md](data-handling.md)).

### Compromised or misconfigured reverse proxy

- Mitigation: `X-Forwarded-For` is honoured only when the direct peer is inside
  `TRUSTED_PROXY_CIDRS`; the forwarded chain is walked right to left past trusted hops
  (`forwardedClientIP`, `internal/api/server.go`), stopping at an unparseable hop. `X-Real-IP` is
  never read, and an over-broad prefix (a public IPv4 range wider than /12 or IPv6 wider than /32;
  a private, loopback, CGNAT or link-local range wider than the range itself) is refused at startup.
  Default is no trusted proxy.
- Residual: a client inside a trusted range can still prepend its own `X-Forwarded-For` value and
  choose its key, so trust only the proxy's address, not a network shared with clients.
- Residual: a proxy in the trusted set can claim any client address, which defeats per-IP limiting.
  A compromised proxy sees all traffic, including credentials and bearer tokens, in the clear.
- Residual: with `LOG_CLIENT_IP=true` the security log's `client_ip` is the same resolved address,
  so any host inside an over-broad `TRUSTED_PROXY_CIDRS` can forge it by sending its own
  `X-Forwarded-For`, and pin its failures on another client's address. Treat `client_ip` as
  evidence only as far as the trusted set is limited to the proxy itself; the account id and the
  limiter class do not depend on it.

### Managed-bridge impersonation

- Mitigation: bridge routes require `Authorization: Bearer <MANAGED_BRIDGE_TOKEN>`, compared in
  constant time; with no token configured they return 503 `managed_bridge_disabled`
  (`withManagedBridge`, `internal/api/server.go`). The service never issues or verifies entitlement
  tokens; it records the flag the bridge sends. Lapse timestamps are preserved on replay so repeated
  signals cannot extend the grace period (`internal/services/managed_bridge_service.go`).
- Residual: whoever holds the bridge token can set the premium flag, trigger lapse, revoke the
  sessions of, re-key the recovery-key package of, and purge managed accounts. A re-key silently
  replaces the owner's phrase-recovery path without erasing data. The holder can also mint a session
  and permit its own start-over, which replaces an account's signed device registry and backup; the
  owner's devices do not accept a registry they are not listed in, and the holder cannot read a
  backup. By naming an entry that never existed, the holder can stop an account's writes until a
  permitted start-over. The bridge never reaches a self-hosted account. Treat it as a high-value secret, restrict the bridge network path, and rotate by
  restarting with a new value.

### Secrets at rest in the runtime

- Mitigation: the bridge token, the metrics token, `FIELD_ENCRYPTION_KEY` and `FIELD_ENCRYPTION_KEY_PREVIOUS` may be supplied as
  files (`*_FILE`, Docker or Compose secrets) so they stay out of the container environment and
  the compose file; both forms set at once is refused at startup.
- Accepted residual: the key is used by AES-GCM in process memory, and a deployment at the strictest
  verification level would need that done in an isolated cryptographic module. A self-hosted
  process holds the key in memory; whoever can read process memory or the mounted secret file reads
  it. Rotation is by operator schedule (`docs/self-hosting.md`), not by expiry.
- Transport: the bridge and metrics hop carries a static bearer token and must be encrypted
  whenever it leaves a single trusted host (direct TLS listener, mesh link or TLS sidecar).

### Metrics endpoint exposure

- Mitigation: the endpoint is off unless `METRICS_ENABLED=true`, and startup refuses that setting
  without `METRICS_BEARER_TOKEN`; the token is compared in constant time (`handleMetrics`).
- Residual: anyone holding the token reads the counters; keep the endpoint internal as well.

## Dependency remediation

Dependencies are Go modules pinned by `go.sum`, scanned by `govulncheck`, `gosec`, CodeQL and Trivy in
CI, and kept current by Dependabot. A vulnerability that reaches code this server runs is fixed on
this schedule, counted from when it is known to affect a released image:

- **Critical**: a patched release within 7 days.
- **High**: a patched release within 30 days.
- **Medium and lower**: the next regular release.

An ordinary update, one that fixes no known vulnerability, is taken within 90 days of the module's
release, or the reason for staying on the older version is recorded in the update's pull request.

A finding in a module the binary does not link (test or CI tooling) is handled in the next regular
dependency update. Each release image is rebuilt from the updated modules, so the fix reaches
operators by pulling the new image; the release notes name any security-relevant dependency bump.

## Resource-intensive and dangerous functionality

The components below can cost the server noticeable CPU, memory or disk, or hold the most sensitive
operations, and are the ones to review first when changing the code or sizing a deployment.

| Component | Why it is called out | Bound |
| --- | --- | --- |
| `modernc.org/sqlite` | Embedded, transpiled SQL engine that runs inside the server process, so a defect is a defect in the process; every query goes through `internal/db` | Parameterized, account-scoped statements only; one database file, single writer; WAL truncated after erasures |
| Database connection | The store opens exactly one SQLite connection (`SetMaxOpenConns(1)`), so every query is serialized | A request that finds the connection busy waits for it in the pool rather than opening another, until its own context ends; a lock held by another process (a CLI run) is waited out for at most `busy_timeout` (5 s), after which the statement fails with a busy error instead of hanging |
| `golang.org/x/crypto` | bcrypt and HKDF, which guard credentials and derive the TOTP-secret key (the AEAD itself is the standard library's AES-GCM) | Used from `internal/security` and the login-timing placeholder in `internal/services`; kept current under the remediation schedule above |
| `filippo.io/edwards25519` | Decodes the Ed25519 public keys a registry entry lists, to refuse the ones a signature check would accept for anyone (small order) or that have a second spelling; its field arithmetic does the same for a second spelling of an X25519 key | Used only by `internal/registry`, which `POST /sync/state` reaches with a valid session; an entry body over 64 KiB is refused before it is parsed |
| bcrypt at cost 12 | Each password or recovery-code check costs on the order of a hundred milliseconds of CPU, which unauthenticated callers can request | The anonymous credential routes are rate-limited per client IP, login also per login identifier; a placeholder hash keeps unknown-login timing equal |
| Blob transfers | A max-size upload holds about 7× `MAX_BLOB_BYTES` in memory while it is processed (a download about 4×) | `MAX_BLOB_BYTES` (default 16 MiB, at most 64 MiB) and a request body limit; at most 4 transfers server-wide and one per account, the rest answer `503 blob_transfer_busy`; blob generation is a compare-and-swap in the write statement |
| State writes (`POST /sync/state`) | Verifies the signatures of up to 512 registry entries and replaces an account's backup and registry in one transaction | A blob transfer slot; 4 MiB of signed objects beside the blob, or up to 44 MiB for a whole registry sent again, one such request at a time server-wide; at most 512 entries and 32 deliveries, counted before an object is built; the sync rate limit; a start-over and a phrase change take the password and TOTP code |
| `FIELD_ENCRYPTION_KEY` | Opens every stored TOTP secret and the server's sign-in keys | Held only in the process environment, never in the database or its backup |
| Account deletion (`DELETE /account`) | Erases every row an account owns, irreversibly | Authenticated and rate-limited per account; one transaction |
| Lapsed-account sweep | Erases managed accounts past `LAPSED_ACCOUNT_GRACE_PERIOD` without an operator in the loop | Managed accounts with a recorded lapse only; `LAPSED_ACCOUNT_SWEEP_MAX_DELETES` caps one run; `0` interval turns it off |
| Managed bridge routes | Can revoke sessions and erase accounts | Require `MANAGED_BRIDGE_TOKEN`, compared in constant time; off when unset |
