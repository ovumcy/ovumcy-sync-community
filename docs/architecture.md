# Architecture

`ovumcy-sync-community` is a self-hosted, zero-knowledge encrypted-sync server. It stores account,
session and device metadata plus opaque ciphertext blobs. It never sees cycle dates, symptoms, notes,
recovery phrases, client master keys or decrypted payloads; those stay on the client. It is also not
an entitlement authority: premium state belongs to the separate managed service, and the community
capability response stays honest about that.

Companion documents: [auth policy and rate limits](security/auth-policy-and-rate-limits.md),
[SECURITY.md](../SECURITY.md) (test-backed claims), [self-hosting](self-hosting.md),
[backup and restore](backup-restore.md), [openapi.yaml](../openapi.yaml).

## Layers

```mermaid
flowchart LR
    client[Client app] -->|HTTPS| proxy[Reverse proxy]
    proxy -->|HTTP| api
    managed[Managed service] -->|HTTP + bearer token| api
    subgraph server[ovumcy-sync-community process]
        api[internal/api] --> services[internal/services]
        services --> db[internal/db]
        services --> security[internal/security]
        services --> registry[internal/registry]
        api --> security
        api --> models[internal/models]
        services --> models
        db --> models
        loops[sweep loops in cmd/] --> services
    end
    db --> sqlite[(SQLite file, WAL)]
```

| Layer | Path | Owns | Must not |
| --- | --- | --- | --- |
| api | `internal/api/server.go` | Transport: route registration, headers and CORS, client IP resolution, rate limiting, body caps, bearer parsing, mapping service errors to status codes, `internal/api/metrics.go` | Touch the database or hold business rules |
| services | `internal/services/` | Business rules: `AuthService`, `TOTPService`, `SyncService`, `ManagedBridgeService`, and the two sweep services | Depend on `http.Request` / `http.ResponseWriter` |
| db | `internal/db/` | Persistence (`repositories.go`), SQLite setup (`sqlite.go`), forward-only migrations (`migrations.go`, `migrations/*.sql`) | Grow HTTP or business decisions |
| models | `internal/models/sync.go` | Transport-free types shared by the layers | Import another layer |
| security | `internal/security/` | Primitives: bcrypt password and recovery-code hashing (`password.go`), opaque tokens (`token.go`), TOTP (`totp.go`), AES-256-GCM field encryption (`field_crypto.go`), the in-memory rate limiter (`rate_limiter.go`) | Know about HTTP or storage |
| registry | `internal/registry/` | The rules of the signed device registry (sync protocol 2): the strict body reader, key checks, signatures and what a new entry may change | Know about HTTP or storage |
| opaque | `internal/opaque/` | The server's half of a sign-in with OPAQUE (RFC 9807), its tickets and the proof of one action. The project's own code, without an independent review | Know about HTTP or storage, or import another layer |

`internal/config/config.go` reads and validates environment configuration once at startup; `cmd/ovumcy-sync-community/`
is the only place the layers are wired together.

## Trust boundaries

- **Client to proxy.** TLS terminates at the reverse proxy (an example Caddy setup is in `deploy/caddy/`).
  The server itself speaks plain HTTP and the container publishes `127.0.0.1:8080` only
  (`docker-compose.yml`).
- **Proxy to server.** The forwarded client address is honoured only when the immediate peer is inside
  `TRUSTED_PROXY_CIDRS`; the rightmost non-trusted `X-Forwarded-For` entry wins, across every
  header line. `X-Real-IP` is never read, and an IPv6 client is keyed by its /64
  (`clientIPForRateLimit`, `forwardedClientIP` in `internal/api/server.go`).
- **Server to SQLite.** One database file, one connection (`SetMaxOpenConns(1)`), WAL journal, foreign
  keys on, 5 s busy timeout, all set in the connection string so every pooled connection carries
  them (`internal/db/sqlite.go`). Session and reset tokens, recovery codes and
  passwords are stored hashed; TOTP secrets and the server's own sign-in keys are AES-256-GCM
  encrypted under `FIELD_ENCRYPTION_KEY` (without it the sign-in keys are stored readable).
  Blobs are stored as received.
- **Managed bridge.** Five machine-to-machine routes under `/managed/` are disabled (503) unless
  `MANAGED_BRIDGE_TOKEN` is set and otherwise require that bearer token, compared in constant time
  (`withManagedBridge`). They carry an account id and, for the lapse signal, a boolean and its as-of;
  the recovery-key re-key also carries a client-wrapped recovery-key package, ciphertext the server
  only format-checks.
- **Browser origins.** CORS is an explicit allowlist (`ALLOWED_ORIGINS`); an unlisted origin gets no
  CORS headers and a `403 origin_not_allowed` on every request, ahead of the rate limiters. So does
  a request without `Origin` that `Sec-Fetch-Site` marks `cross-site` or `same-site`, except on the
  monitoring routes (`/healthz`, `/readyz`, `/metrics`).
- **Host names.** With `ALLOWED_HOSTS` set, a request whose `Host` is not listed (an IP literal or
  `localhost` always passes) gets `403 host_not_allowed` ahead of the origin check and the rate
  limiters: a page on a domain rebound to the server's address (DNS rebinding) sends same-origin
  requests without `Origin`, and only the `Host` still names that domain. `POST /auth/opaque/start`
  also carries the name the app connected to, and there only listed names pass, addresses included.

## Request lifecycle

1. `Server.ServeHTTP` sets the baseline hardening headers (`Cache-Control: no-store`, CSP, `X-Frame-Options`,
   `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) and applies CORS. `OPTIONS` ends here.
   A request with a body not declared `application/json` ends here too, with `415 unsupported_media_type`,
   before any rate limiter.
2. The mux dispatches by method and path; a handler panic is converted to a clean `500 internal_error`
   without logging request content.
3. Routes that need a session are wrapped in `withAuth`, which resolves the bearer token to an account
   (`AuthService.Authenticate`) before the handler body runs; the managed routes are wrapped in
   `withManagedBridge` instead. Anonymous auth routes skip this step.
4. Inside the handler: the rate limiter first (client IP resolved by `clientIPForRateLimit` for per-IP
   keys, the account id for per-account keys; see the policy document for each route's limiter and key),
   then the body cap and strict JSON decode (unknown fields and trailing data are rejected, `decodeJSON`;
   a signed object of protocol 2 decodes itself and passes over unknown members, `registry.Signed`).
   Because `withAuth` runs first, per-account limiting applies only to callers holding a valid session.
   The three blob-carrying routes (`PUT` / `GET /sync/blob` and `PUT /sync/rekey`, which writes the
   recovery-key package and the blob in one transaction) then take one of four server-wide transfer slots,
   one transfer per account, before reading the body; a refused one answers `503 blob_transfer_busy`.
5. The handler calls one service method; the service applies the rules and calls the store; the store
   scopes every query by account (and device where relevant).
6. Errors are mapped to stable JSON keys (`{"error": "<key>"}`) in the api layer only.

## Background work

All loops run inside `serve` and stop with the server's shutdown signal (`runServe` in
`cmd/ovumcy-sync-community/main.go`).

| Work | Where | Cadence |
| --- | --- | --- |
| Lapsed-account sweep: erases managed accounts whose lapse marker is older than the grace period | `runLapsedAccountSweepLoop`, `services.LapsedAccountSweepService` | `LAPSED_ACCOUNT_SWEEP_INTERVAL` (default 24h), grace `LAPSED_ACCOUNT_GRACE_PERIOD` (default 60 days), page size `LAPSED_ACCOUNT_SWEEP_LIMIT` (0 means the store default, 500); a run drains every eligible account page by page |
| Expired-rows sweep: deletes expired sessions, password-reset tokens, TOTP challenges and used password proofs | `runExpiredRowsSweepLoop`, `services.ExpiredRowsSweepService` | `EXPIRED_ROWS_SWEEP_INTERVAL` (default 24h), batch size `EXPIRED_ROWS_SWEEP_LIMIT` (0 means the store default, 500); a run drains each table batch by batch |
| Rate-limiter sweep: drops fully elapsed entries | `maybeSweepLocked` in `internal/security/rate_limiter.go` | Not a goroutine: amortized inside `Allow`, once every 1024 calls |

The first run of each loop happens ten minutes after boot (or one interval, if shorter), and a non-positive interval disables the loop.
Expiry is enforced at read time regardless, so the sweeps only bound table growth.

## CLI subcommands

`ovumcy-sync-community <subcommand>` (`run` in `cmd/ovumcy-sync-community/main.go`):

| Subcommand | Purpose |
| --- | --- |
| `migrate` | Applies embedded forward-only migrations and records them in `schema_migrations` |
| `serve` | Opens the database, refuses to start if the schema is not initialized, makes the server's sign-in keys at the first start and refuses to start when stored ones do not open (`openSignInKeys`), starts the HTTP server and the sweep loops |
| `healthcheck` | Used by the container `HEALTHCHECK` (`Dockerfile`); probes the local server's `/readyz` and exits non-zero on a non-2xx answer |
| `purge-lapsed-accounts` | On-demand run of the lapsed-account purge; flags `-dry-run` and `-limit N` (page size; a run drains every eligible account); refuses a database whose schema is not current instead of migrating it |
| `replace-sign-in-keys` | Adds a set of sign-in keys, and with `-delete-lost` deletes the sets that no longer open (without it, it refuses while there are any); without `-confirm` it only counts them; refuses a database whose schema is not current |

## Data model

Migrations live in `internal/db/migrations/` and are forward-only; a database migrated past the build is
detected and refused (`internal/db/migrations_schema_ahead_test.go`).

| Table | Introduced | Purpose |
| --- | --- | --- |
| `accounts` | 0001 | Account id, normalized login, password hash; later columns: `recovery_code_hash` (0004), `mode` and `premium_active` (0003), `totp_secret_encrypted`, `totp_enabled`, `totp_last_used_step` (0005), `lapsed_at` (0008), `entitlement_signal_as_of` (0011), `sessions_revoked_as_of` (0014), `bridge_state_writes` (0021) |
| `sessions` | 0001 | Hashed session token, created / last seen / expiry times; `device_id` (bound device, nullable) added in 0010 |
| `devices` | 0001 | Per-account device id and label, which sessions are bound to; the signed list of devices is `device_registry_entries` |
| `encrypted_blobs` | 0001 | One ciphertext blob per account: schema version, generation, SHA-256 checksum, size |
| `recovery_key_packages` | 0002 | The client-wrapped recovery key package (opaque hex fields) |
| `password_reset_tokens` | 0004 | One hashed reset token per account; `consumed_at` added in 0007 |
| `totp_challenges` | 0005 | Hashed login second-factor challenge ids; `failed_attempts` added in 0006 |
| `totp_failure_windows` | 0009 | Per-account failed-TOTP count and window start (unix seconds) |
| `managed_revoke_tombstones` | 0015 | Newest stamped managed revoke for an id with no account row when it arrived, or whose account was erased; no foreign key |
| `device_registry_entries` | 0020 | Signed device registry of sync protocol 2, append-only by `seq`; exact signed bytes. `POST /sync/state` writes the three 0020 tables and the blob in one transaction |
| `epoch_key_deliveries` | 0020 | The current epoch key sealed to each listed device |
| `recovery_packages_v2` | 0020 | The current epoch key sealed to the recovery key |
| `managed_expected_entries` | 0021 | The registry entry the managed service remembers while the stored registry lacks it |
| `replaced_registry_entries` | 0021 | Hashes of the entries a managed account's start-over replaced |
| `managed_state_permissions` | 0021 | One hashed, short-lived permission per managed account for a phrase change or start-over |
| `backup_headers` | 0022 | The header log: the signed public header of each of an account's newest 1,024 protocol 2 backups, written in the backup's own transaction; no times and no rowid |
| `opaque_server_keys` | 0023 | The server's keys for sign-in with OPAQUE (RFC 9807), one row per key set; belongs to no account |
| `opaque_used_tickets` | 0023 | Ids of used password proofs; belongs to no account, no rowid |

Every child table of an account except `managed_revoke_tombstones` references `accounts(id)` with `ON DELETE CASCADE`; an erase still deletes each table explicitly (`accountChildTables`) and then keeps one tombstone for a stamped managed account.

## Deployment topology

One container, one process, one SQLite file on a bind-mounted volume, run as a non-root user
(`Dockerfile`, distroless base). The compose file runs `serve` against `/data` and publishes the port on
loopback; a reverse proxy in front provides TLS and sets the forwarded client address. State is a single
file plus WAL, so the server is a single instance by design, and rate-limit counters are per process and
reset on restart (see SECURITY.md, accepted residual risks). Configuration is environment-only; defaults
are in `internal/config/config.go`. Operational detail is in [self-hosting](self-hosting.md).
