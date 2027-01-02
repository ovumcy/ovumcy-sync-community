# Auth policy and rate limits

This is the route-by-route policy as implemented in `internal/api/server.go` (`routes()`), with the
numbers at their defaults from `internal/config/config.go`. The claims are pinned by tests listed in
[SECURITY.md](../../SECURITY.md); this page does not duplicate that matrix. See
[architecture](../architecture.md) for where the limiter sits in the request lifecycle.

## Defaults used below

| Setting | Default |
| --- | --- |
| `AUTH_RATE_LIMIT_COUNT` / `AUTH_RATE_LIMIT_WINDOW` | 5 per 15m (fixed window per key), credential routes |
| `SYNC_RATE_LIMIT_COUNT` / `SYNC_RATE_LIMIT_WINDOW` | 10 per 1m (fixed window per key), sync routes |
| Read-state budget | 30 x `SYNC_RATE_LIMIT_COUNT` = 300 per 1m (`sessionReadRateLimitMultiplier`) |
| `MAX_BLOB_BYTES` | 16 MiB (16777216) |
| `SESSION_TTL` | 720h |
| `SESSION_IDLE_TTL` | 336h, or `SESSION_TTL` when shorter; `0` disables; startup refuses a negative value or one above `SESSION_TTL` |
| `MAX_SESSIONS_PER_ACCOUNT` | the larger of 10 and 2 x `MAX_DEVICES` live sessions per account; startup refuses a value below `MAX_DEVICES` |

A throttled request gets `429` with `{"error": "rate_limited"}` and `Retry-After` set to
the seconds left in the spent window, rounded up (`allowUnderLimiter`; at most the limiter's window: 900 by default on the credential routes,
60 on the sync and read-state routes). Each limiter key is prefixed with the request path (or an explicit route key), so
every route has its own bucket. Limiter state is in memory, per process, and a restart clears it. The
TOTP code budgets below are in memory too; the one stored count is the per-pending-enrollment lifetime
count (`totp_failure_windows`, `ReservePendingEnrollmentTOTPAttempt`), which survives a restart and a
clock step back. A TOTP budget's `429`
carries a `Retry-After` of the seconds left in its window (1–900).

Limiter keys: **IP** is the client IP resolved by `clientIPForRateLimit` (the socket peer, or the
rightmost non-trusted forwarded address when the peer is in `TRUSTED_PROXY_CIDRS`), an IPv6 client
keyed by its /64; **account** is the
authenticated account id; **login** is the lowercased, trimmed login from the request body.

## Routes

| Route | Auth | Limiter and key | Budget (default) | Body cap |
| --- | --- | --- | --- | --- |
| `GET /healthz` | none | none (deliberate) | unlimited | none |
| `GET /readyz` | none | none (deliberate) | unlimited | none |
| `GET /metrics` | bearer `METRICS_BEARER_TOKEN` (required when `METRICS_ENABLED`); 404 unless `METRICS_ENABLED` | none (deliberate) | unlimited | none |
| `POST /auth/register` | none | auth, IP | 5/15min | 4 KiB |
| `POST /auth/login` | none | auth, IP, and a second auth bucket on login; a login that issues a session refunds both | 5/15min each; both must pass | 4 KiB |
| `POST /auth/opaque/register` | none, and 403 when registration is closed; or a reset token in the body | auth, IP, and the login's bucket of `POST /auth/login`, given back when the new account is stored. With a reset token the bucket is one for the resets of its account, `reset_record:<account>`, and once it is spent the login's; the reset gives neither back | 5/15min each; both must pass | 4 KiB |
| `POST /auth/opaque/start` | none; 403 for a `server_name` outside `ALLOWED_HOSTS`, charged to the IP only | the two buckets of `POST /auth/login`, for a login without an account too; a sign-in with a valid proof gives both back, one that stops at a TOTP challenge gives back only the IP's. Past the login's budget it answers only a device attached to the account | as `POST /auth/login` | 4 KiB |
| `POST /auth/opaque/start` with a session | session; 403 for a `server_name` outside `ALLOWED_HOSTS` and for a managed account, 409 for an account without a registration record, 404 for a `cancel-reset` while no reset is held, all four before the step-up bucket | sync, session (`opaque_start:<account>:<session>`), and one slot of the step-up bucket `stepup:<account>`, two for `change-password`; a valid proof gives them back. `cancel-reset` is gated by a step-up bucket of the session alone and only counted in the account's | 10/min; 5/15min | 4 KiB |
| `POST /auth/login` with `Ovumcy-Proof` | a password proof in the header | auth, IP, in a bucket of its own (`proof:<ip>`) that is charged before the proof is opened and given back when it opens; the start has charged the buckets of `POST /auth/login` | 5/15min | 4 KiB; header 512 bytes |
| `POST /auth/forgot-password` | none | auth, IP | 5/15min | 4 KiB |
| `POST /auth/reset-password` | reset token in body | auth, IP | 5/15min | 4 KiB |
| `POST /auth/totp/challenge` | challenge id in body; 503 if no `FIELD_ENCRYPTION_KEY` | auth, IP | 5/15min | 4 KiB |
| `DELETE /auth/session` | the bearer token it revokes | auth, IP; a revoke that finds its session refunds the slot | 5/15min | none read |
| `POST /auth/change-password` | session | auth, account | 5/15min | 4 KiB |
| `POST /auth/recovery-code/regenerate` | session | auth, account | 5/15min | 4 KiB |
| `POST /auth/totp/enroll` | session | auth, account | 5/15min | 4 KiB |
| `POST /auth/totp/verify` | session | auth, account | 5/15min | 4 KiB |
| `POST /auth/totp/disable` | session | auth, account | 5/15min | 4 KiB |
| `GET /auth/session` | session | read, account | 300/min | none |
| `DELETE /account` | session + current password (+ TOTP code if enrolled) | auth, account | 5/15min | 4 KiB |
| `GET /sync/capabilities` | session | read, account | 300/min | none |
| `GET /sync/devices` | session | read, account | 300/min | none |
| `POST /sync/devices` | session | sync, account | 10/min | 4 KiB |
| `DELETE /sync/devices/{device_id}` | session (+ current password and TOTP code if enrolled) | sync, account (stable key `sync_devices_remove:<account>`, not the path) | 10/min | 4 KiB, optional |
| `GET /sync/recovery-key` | session | sync, account | 10/min | none |
| `PUT /sync/recovery-key` | session + current password (+ TOTP code if enrolled); session alone when the package equals the stored one (no write, no step-up bucket); a managed session stores only a first package, with no password and no step-up bucket | sync, account | 10/min | 8 KiB |
| `GET /sync/registry` | session | sync, account (one bucket whatever `from_seq` is) | 10/min | none |
| `GET /sync/registry/delivery` | session | sync, account (one bucket whatever `device_id` is) | 10/min | none |
| `GET /sync/recovery-package` | session | sync, account | 10/min | none |
| `GET /sync/header-log` | session | sync, account (one bucket whatever `from_counter` is) | 10/min | none |
| `GET /sync/blob` | session | sync, account | 10/min | none |
| `PUT /sync/blob` | session | sync, account | 10/min | base64 of `MAX_BLOB_BYTES` plus 8 KiB: 22377816 bytes at the default (`encodedBlobRequestLimit`) |
| `PUT /sync/rekey` | session + current password (+ TOTP code if enrolled) when the package differs from the stored one; session alone when it equals the stored one (no step-up bucket); a managed session stores only a first package | sync, account (its own bucket, `/sync/rekey:<account>`) | 10/min | base64 of `MAX_BLOB_BYTES` plus 16 KiB: 22386008 bytes at the default |
| `POST /sync/state` | session + device signatures (a replacement of the recovery package alone: a listed device's signature over the stored package too); also the current password (+ TOTP code if enrolled) for `start_over` and for a changed recovery phrase, which draw on the step-up bucket; a managed session brings a one-time permission from the bridge for these two instead (none for what brings back a registry entry the bridge remembers and this server lost), and is refused (`403 managed_account_step_up`) until its managed service issues them | sync, account | 10/min | the `PUT /sync/blob` cap plus 4 MiB; plus 44 MiB for one request at a time server-wide |
| `POST /managed/session` | `MANAGED_BRIDGE_TOKEN` bearer; 503 if unset | none (deliberate) | unlimited | 4 KiB |
| `DELETE /managed/accounts/{account_id}` | `MANAGED_BRIDGE_TOKEN` bearer | none (deliberate) | unlimited | none |
| `POST /managed/accounts/{account_id}/premium` | `MANAGED_BRIDGE_TOKEN` bearer | none (deliberate) | unlimited | 4 KiB |
| `POST /managed/accounts/{account_id}/sessions/revoke` | `MANAGED_BRIDGE_TOKEN` bearer | none (deliberate) | unlimited | none (no body read) |
| `PUT /managed/accounts/{account_id}/recovery-key` | `MANAGED_BRIDGE_TOKEN` bearer | none (deliberate) | unlimited | 8 KiB |
| `POST /managed/accounts/{account_id}/state-permission` | `MANAGED_BRIDGE_TOKEN` bearer | none (deliberate) | unlimited | 4 KiB |

Notes on the table:

- Session routes authenticate first (`withAuth`): an invalid bearer token answers 401 after charging only
  the per-IP `unauthenticated:<ip>` bucket (below); per-account limiting only ever applies to a caller with
  a valid session.
- The 30x read budget covers exactly three routes: `GET /auth/session`, `GET /sync/capabilities`,
  `GET /sync/devices`. `GET /sync/blob`, `GET /sync/recovery-key`, `GET /sync/recovery-package`,
  `GET /sync/header-log` and the two `GET /sync/registry` routes are not in that set and use the
  10/min per-account sync budget.
- Login carries a second ceiling keyed on the normalized login (`login_identifier:<sha256 of login>` in
  the same limiter, so a key has a fixed size and the limiter holds no login in the clear), so a distributed attacker cannot multiply the budget across source IPs. A slot is reserved
  before the password check and refunded when the login issues a session, so only failures (and
  password successes that stop at a TOTP challenge) stay charged. Someone can exhaust a known
  login's budget for as long as they keep failing, so a spent bucket does not stop a request that
  names a `device_id` (optional; `login_device_id` in the capability document): it is charged to its
  own `login_device:<sha256 of login and device id>` bucket at the same budget (refunded when it
  issues a session), and succeeds only when the password is right and the device is attached to the
  account. Once the device is confirmed attached, the attempt also draws on the account-wide
  `login_device_account:<account>` bucket (same budget, refunded on a session), so rotating through
  an account's attached devices adds no guesses; the id is trimmed first. The two buckets are
  separate, so a caller who knows an attached device id gets up to 2 × `AUTH_RATE_LIMIT_COUNT`
  guesses per window (accepted residual, SECURITY.md); the same caller can also spend the account-wide
  bucket with wrong passwords, so the owner's attached devices are refused until the window ends and
  the recovery code (forgot-password) is the way in. A right password from an
  unattached device is the same 401 `invalid_credentials` as a wrong
  one, after one timing equalization. A request with no device id, or one over 128 bytes, still gets
  429. The TOTP challenge leg needs no change: a challenge exists only after a right password, so
  someone without the password cannot spend its budgets. `stepup:<account>` is unchanged for the same
  reason: only a session holder can spend it. A successful `POST /auth/forgot-password` (the recovery
  code proven) clears the login's bucket once per window and account; past that it opens the reset
  and leaves the bucket as it is, with the same answer. An empty login consumes no slot.
- Registration: taken-login refusals (`400 registration_failed`) are counted per client address in a
  24-hour window (`register_failure:<ip>`, 4 × `AUTH_RATE_LIMIT_COUNT`, 20 at the default); past it
  every registration from that address answers 429 until the window ends. Successful and malformed
  registrations are refunded.
- `POST /auth/totp/challenge` is limited before it reports `503 totp_not_configured`, so the
  configuration cannot be probed at an unmetered rate. TOTP enroll, verify and disable charge their
  per-account bucket before the same answer, and every device, recovery-key and blob route charges its
  per-account bucket before it answers `403 sync_disabled`: no early refusal is unmetered.
- Every session-authenticated route first passes a per-client-IP bucket (`unauthenticated:<ip>` in the
  read-state limiter, 30x budget) before the session lookup. A valid session refunds its slot, so only
  failed lookups stay charged and callers sharing an address are not throttled by each other's traffic.
  A request the handler answers 429 (its per-account budget spent) re-charges the slot, so a session
  over its budget stops at the IP gate instead of paying for a session lookup on every retry.
- `PUT /sync/blob`, `GET /sync/blob`, `PUT /sync/rekey` and `POST /sync/state` also share a server-wide limit of 4 concurrent
  transfers, and one transfer at a time per account, taken after the route's own limiter. An account's
  second transfer while its first is in progress or waiting, and any transfer still waiting for a slot after
  at most 2 s, answers `503 blob_transfer_busy` with `Retry-After` (at least 2 s). The refusal is metered
  like any other request by the route's per-account bucket.
- The body is decoded strictly: unknown fields and trailing data are `400 invalid_json`, as is any body over
  the cap.
- Every session route that asks for the current password takes `Ovumcy-Proof` in its place, and an
  account with a registration record has no other way. The proof draws on a bucket of its session
  (`proof:<account>:<session>`, 5/15min), given back when it opens like the one of a sign-in, the route's
  own limiter applies as before, and the step-up bucket has been charged by the start. A password sent for such an account is refused (`409 password_proof_required`) without a
  compare and without a charge.
- With `AUTH_RATE_LIMIT_COUNT=1` an account with a registration record cannot change its password: the
  start costs two attempts (its answer tests one guess at the present password and one through the new
  record), and the bucket holds one. Use `2` or more.
- Raising `AUTH_RATE_LIMIT_*` moves every credential bucket (the step-up bucket included); raising `SYNC_RATE_LIMIT_*` moves the sync buckets and the read budget, which has no
  separate setting.

### Deliberately unlimited

- `GET /healthz`, `GET /readyz`: polled on a fixed interval by the container `HEALTHCHECK` and by uptime
  monitors. A 429 would be reported as an outage and could get a healthy server restarted. Both are
  cheap: `/healthz` touches nothing, and `/readyz` reuses one schema check for a second, with
  concurrent probes sharing the check in flight, so a probe flood cannot hold the single database
  connection.
- `GET /metrics`: a scrape endpoint, off unless `METRICS_ENABLED`, always gated by `METRICS_BEARER_TOKEN`
  (startup refuses `METRICS_ENABLED=true` without it).
- `/managed/*`: unreachable without the operator-held `MANAGED_BRIDGE_TOKEN` (at least 32 bytes,
  enforced at startup), refused at the public edge by the bundled proxy examples, and its one caller is a
  first-party service that may reconcile in bursts. A per-IP ceiling would throttle the operator's own
  control plane without stopping anyone who lacks the token.

## Credential and token policy

| Item | Value | Source |
| --- | --- | --- |
| Password length | at least 12 Unicode runes after trimming whitespace; at most 1024 UTF-8 bytes (`MaxPasswordBytes`); a password over 72 bytes is stored as bcrypt of its SHA-256 under a marker, one of at most 72 bytes stays plain bcrypt, and an input over 72 bytes never matches a plain hash; not on the embedded common-password list, not containing "ovumcy" or (register, change-password; 4+ bytes) the login; all rejected as weak before a reset token is consumed; login never applies these rules | `ValidatePassword`, `internal/security/password.go` |
| Login | lowercased and trimmed, 3 to 254 bytes on registration (`MaxLoginBytes`; login does not re-check it), the `managed:` prefix is reserved and rejected | `NormalizeLogin`, `ValidateLogin` |
| Device id and label | 8 to 128 bytes and, unless the label is missing or empty, 2 to 64 bytes after trimming on attach (`MaxDeviceIDBytes`, `MaxDeviceLabelBytes`); removal does not re-check them | `SyncService.newDeviceRow` |
| Request body media type | a request with a body must declare `application/json`, else 415 `unsupported_media_type` before any limiter, so a cross-site `text/plain` POST cannot spend a per-IP bucket | `Server.ServeHTTP` |
| Request origin | a request of any method whose `Origin` is not in `ALLOWED_ORIGINS` answers 403 `origin_not_allowed` before any limiter, so a cross-site body-less no-cors POST cannot spend a per-IP bucket; a request without `Origin` passes unless its `Sec-Fetch-Site` is `cross-site` or `same-site` (a cross-site no-cors GET), which gets the same 403 except on `/healthz`, `/readyz` and `/metrics` (browsers send `Sec-Fetch-Site` only over HTTPS or to localhost, so over plain HTTP such a GET still reaches the session-lookup bucket) | `Server.ServeHTTP` |
| Password and recovery-code hashing | bcrypt, cost 12 (`PasswordHashCost`); older lower-cost hashes are re-hashed on the next successful login | `internal/security/password.go`, `AuthService.Login` |
| Session lifetime | `SESSION_TTL`, default 720h; stored as a hash, never in plaintext. A managed account's session also ends at the next start of `serve` | `internal/config/config.go`, `AuthService.newSession`, `Store.EndManagedSessions` |
| Session idle bound | `SESSION_IDLE_TTL`, default 336h: a session with no authenticated request for that long is over (see "Idle sessions") | `AuthService.Authenticate`, `liveSessionSQL`, `Store.TouchSession` |
| Password-reset token lifetime | 30 minutes, single use (`PasswordResetTokenTTL`) | `internal/services/auth_service.go` |
| TOTP login challenge lifetime | 5 minutes, single use (`TOTPChallengeTTL`) | `internal/services/totp_service.go` |
| TOTP failed attempts per challenge | 5, after which the challenge is burnt (`maxTOTPChallengeFailedAttempts`) | `internal/services/totp_service.go` |
| TOTP code attempts | Three separate budgets by purpose (`maxTOTPAttempts`, `TOTPAttemptWindow`): the sign-in challenge; the enrollment verify; the in-session step-up (disable, recovery-code regeneration, password change, account deletion, the recovery-key overwrite and device removal on an enrolled account). Each is 5 per fixed 15-minute window, keyed by client and by account, refused with 429 `rate_limited` (`Retry-After` at the window's end) when either bucket is spent. Every client bucket carries the account, so accounts sharing an address never draw each other's budget and a success on one account forgives nothing spent against another. A new login does not reset the sign-in budget; a sign-in success clears only that client's bucket (the account bucket keeps other clients' failures), an in-session success does the same (the pooled account bucket is never refilled by an owner's step-up), a code the store failed to claim gives its slot back, a completed enrollment clears the account buckets. Enrollment verify also gets 10 attempts per pending secret in total, with no window restart (a successful verify hands out a recovery code, so pacing must not help): the first attempt past those 10 that the rolling budget admits answers 409 `totp_enrollment_discarded` and discards the pending secret, and only an enrollment start, which needs the password, opens a new one. Held in memory: a restart clears the rolling budgets (the per-pending-secret count is stored). Trade-off: someone holding the password can keep the account's sign-in budget spent and so lock the owner's sign-in TOTP step while it lasts, but not the owner's in-session step-ups, which draw their own budget; a stolen session without the password can spend only an owner's pending enrollment, and changing the password revokes that session | `internal/services/totp_attempt_budget.go`, `internal/services/totp_service.go`, `Store.ReservePendingEnrollmentTOTPAttempt` |
| TOTP code | 6 digits, 30 s step; a used step cannot be replayed | `internal/security/totp.go`, `totp_replayed` |
| TOTP secret at rest | AES-256-GCM under `FIELD_ENCRYPTION_KEY` | `internal/security/field_crypto.go` |
| Server's sign-in keys at rest | AES-256-GCM under `FIELD_ENCRYPTION_KEY`, readable without it | `internal/services/sign_in_keys.go` |

## Session revocation on posture changes

| Event | Sessions revoked | Code |
| --- | --- | --- |
| Change password (needs password, plus a current code on an enrolled account) | all except the caller's current session; the recovery code rotates (returned once in the response), pending reset tokens and TOTP challenges are deleted, and a pending enrollment secret is discarded, in one transaction | `AuthService.ChangePassword`, `Store.ChangeAccountPassword` |
| Reset password (recovery code flow) | all; pending TOTP challenges and reset tokens are deleted too, and the password and recovery code rotate | `AuthService.ResetPassword` |
| Recovery-code regeneration (needs password, plus a current code on an enrolled account) | all, the caller's included; pending TOTP challenges and reset tokens are deleted too, in the transaction that rotates the code | `AuthService.RegenerateRecoveryCode`, `Store.UpdateAccountRecoveryCodeHash` |
| Cancel of a held reset (same step-up) | all, the caller's included; the recovery code rotates, and pending TOTP challenges and reset tokens are deleted too | `AuthService.CancelPendingPasswordReset` |
| TOTP enrollment verified | all except the caller's current session; the recovery code rotates (returned once in the response) and pending reset tokens are deleted, in the transaction that enables TOTP | `TOTPService.CompleteEnrollment`, `Store.EnableTOTPAndRotateRecoveryCode` |
| TOTP disabled (needs password and current code) | all | `TOTPService.Disable` |
| Entitlement lapse signal (`active=false`) | all | `ManagedBridgeService.SetAccountLapseSignal` |
| Logout | the presented session | `AuthService.RevokeSession` |
| Sign-in past `MAX_SESSIONS_PER_ACCOUNT` (password login, TOTP challenge, managed-bridge session) | the account's sessions beyond the cap, expired or idle ones first, then the oldest by creation (not by last use), never the one just minted, in the minting transaction | `Store.mintCappedSession` |
| Account delete | everything for the account (cascade) | `AuthService.DeleteAccount` |

TOTP enroll-start leaves sessions untouched; the revocation for enrollment happens at verify.
Recovery-code regeneration spares no session because it answers a leaked code, and a session obtained
with that code cannot be told apart from the caller's. Its response still carries the new code; the
client then signs in again.

### Idle sessions

A session that makes no authenticated request for `SESSION_IDLE_TTL` (default 336h, two weeks) is
over, even though its absolute `SESSION_TTL` has not run out: `Authenticate` refuses it, and the
in-transaction session guard every session-authenticated write re-checks (`liveSessionSQL`, device
attach) applies the same bound against the session's `last_seen_at`. Each authenticated request
moves `last_seen_at` forward; a refused request does not, so presenting an idle token again never
reopens it. The bound is exclusive: a session last seen exactly `SESSION_IDLE_TTL` ago is over.
`0` disables the idle bound; startup refuses a negative value, a positive one under `1m`, or one
above `SESSION_TTL`, and when `SESSION_IDLE_TTL` is unset its default is the shorter of 336h and
`SESSION_TTL`. Unlike a change to `SESSION_TTL`, a lower `SESSION_IDLE_TTL` applies to existing
sessions at the next restart. An idle session's row stays until its `expires_at` sweep, and the
session cap evicts idle sessions before live ones. Idleness is computed on each request, not
recorded: raising `SESSION_IDLE_TTL` (or setting it to `0`) and restarting makes a session refused
as idle valid again until its `expires_at`. While a leaked token is suspected, lower the bound and
never raise it; ending the sessions (below) is what removes them.

### Session list and targeted revoke (decision)

There is no route listing an account's sessions or ending one other session by id. The levers are
the table above: logout ends the presented session, removing a device ends the sessions bound to
it, a password change ends every other session (and rotates the password a leaked token may have
come with), a reset ends all of them, and the idle bound ends sessions nobody uses. An account
holds at most `MAX_SESSIONS_PER_ACCOUNT` sessions, one per signed-in client, so "end every other
session" is the containment step a suspected leak needs.

An operator ends sessions directly in the database, with the server stopped and a backup taken
first (`docs/backup-restore.md`), using the `sqlite3` command-line tool on the host:

```sh
# one account's sessions
sqlite3 ./data/ovumcy-sync-community.sqlite \
  "DELETE FROM sessions WHERE account_id = (SELECT id FROM accounts WHERE login = lower(trim('user@example.com'))); SELECT changes();"
# every session on the server
sqlite3 ./data/ovumcy-sync-community.sqlite "DELETE FROM sessions;"
```

Logins are stored lower-cased and trimmed, hence `lower(trim(...))`; a managed account's login is
`managed:<account id>`. The first command prints how many sessions it removed: `0` means no account
has that login (or it had no sessions), not that its sessions were ended.

Each affected client gets `401` on its next request and signs in again; account data, devices and
blobs are untouched.

## Enumeration and timing safety

- Login returns the same `invalid_credentials` for an unknown login, a wrong password and a managed
  account; each of those paths burns a bcrypt compare at the current cost
  (`equalizePasswordTiming`, `internal/services/auth_service_timing.go`) so latency does not distinguish them.
- Forgot-password does the same for an unknown login, an account with no recovery code, and a wrong
  recovery code, all answering `invalid_recovery_credentials`.
- Reset tokens, session tokens and TOTP challenge ids are looked up by hash; the metrics and bridge bearer
  checks use constant-time comparison.
- Login never returns a session token and a TOTP challenge in the same response, and an enrolled account
  fails closed (503 `totp_not_configured`) when the server has no field encryption key.
- Registration is the one place existence shows: a taken login answers `400 registration_failed`, distinct
  from `invalid_registration_input`. Registration is limited per IP as the mitigation, and
  `REGISTRATION_ENABLED=false` closes it outright (`403 registration_disabled` before the body or the limiter).

Tests backing each claim are indexed in the Test Enforcement Matrix of [SECURITY.md](../../SECURITY.md)
(Passwords, Password Change, Recovery Codes and Password Reset, Timing Parity, Sessions, Two-Factor
Authentication, Rate Limiting, Managed Bridge).
