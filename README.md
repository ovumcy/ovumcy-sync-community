[![CI](https://github.com/ovumcy/ovumcy-sync-community/actions/workflows/ci.yml/badge.svg)](https://github.com/ovumcy/ovumcy-sync-community/actions/workflows/ci.yml)
[![Security](https://github.com/ovumcy/ovumcy-sync-community/actions/workflows/security.yml/badge.svg)](https://github.com/ovumcy/ovumcy-sync-community/actions/workflows/security.yml)
[![CodeQL](https://github.com/ovumcy/ovumcy-sync-community/actions/workflows/codeql.yml/badge.svg)](https://github.com/ovumcy/ovumcy-sync-community/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/ovumcy/ovumcy-sync-community/badge)](https://securityscorecards.dev/viewer/?uri=github.com/ovumcy/ovumcy-sync-community)
[![Coverage](https://codecov.io/gh/ovumcy/ovumcy-sync-community/graph/badge.svg)](https://app.codecov.io/gh/ovumcy/ovumcy-sync-community)
[![Tested](https://img.shields.io/badge/tested-mutation%20%C2%B7%20fuzz%20%C2%B7%20property-2ea44f)](https://github.com/ovumcy/ovumcy-sync-community/blob/main/TESTING.md)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/License-PolyForm%20NC%201.0.0-blue.svg)](https://polyformproject.org/licenses/noncommercial/1.0.0/)
[![Go Version](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go)](https://go.dev/)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker)](https://github.com/ovumcy/ovumcy-sync-community/actions/workflows/docker-image.yml)
[![Release](https://img.shields.io/github/v/release/ovumcy/ovumcy-sync-community?display_name=tag&sort=semver)](https://github.com/ovumcy/ovumcy-sync-community/releases)
[![Self-hosted](https://img.shields.io/badge/Self--hosted-yes-2ea44f)](https://github.com/ovumcy/ovumcy-sync-community/blob/main/docs/self-hosting.md)
[![Zero-knowledge](https://img.shields.io/badge/Zero--knowledge-transport-2ea44f)](#what-the-server-can-see)
[![No telemetry](https://img.shields.io/badge/Telemetry-none-2ea44f)](#what-the-server-can-see)

# ovumcy-sync-community

**Self-hosted, zero-knowledge encrypted-sync backend for the [Ovumcy](https://github.com/ovumcy/ovumcy-app) period & cycle tracker.**

Run your own Ovumcy sync server so your devices can back up and stay in sync — without handing a cloud vendor your readable health data. The server only ever holds **ciphertext it cannot decrypt**: your cycle dates, symptoms, and notes are encrypted on your phone, with a key the server never receives.

> The Ovumcy app is local-first. This server is the **optional** transport for encrypted backup, restore, and multi-device sync. You only need it if you want those.

## Why run your own sync server

- **You keep the keys.** Health data is encrypted on the client; the server stores opaque blobs. Even a fully compromised server (or its operator) cannot read your cycle data.
- **No lock-in, no tracking.** No accounts with a third party, no analytics, no ad trackers, no outbound telemetry.
- **Small and auditable.** One Go binary, one SQLite file, a narrow HTTP surface you can read end to end — and a [machine-readable API spec](openapi.yaml).
- **Multi-device.** Back up on one device, restore on another, all end-to-end encrypted.

## What the server can see

![Zero-knowledge boundary: the Ovumcy app on the owner's device encrypts all health data with a master key the server never receives; only ciphertext and metadata cross the boundary. The sync server stores account, session, and device metadata plus opaque ciphertext, and never sees cycle dates, symptoms, notes, the recovery phrase, the client master key, or any decrypted payload.](docs/assets/zero-knowledge.svg)

The boundary is deliberate and narrow. The server **may** hold:

- the account login you chose on your own server, and bearer-session metadata;
- attached device IDs, and their labels until the account has a signed device registry;
- capability metadata (device limits, blob-size limits);
- encrypted-blob metadata (generation, checksum, ciphertext size, timestamps);
- the wrapped recovery-key package (opaque ciphertext);
- once an app that uses sync protocol 2 stores them: the signed device registry (device IDs, public
  keys and encrypted device names) and the backup keys sealed to each device and to the recovery
  phrase's public key.

The server **never** holds:

- cycle dates, symptoms, notes, or any plaintext health content;
- your recovery phrase or client master key;
- any decrypted sync payload.

## FAQ

**Can the server read my cycle data?** No. The app encrypts everything with a random master key generated on your device. Your recovery phrase wraps that key so it can be restored; the key is not derived from the phrase. The server receives only ciphertext and cannot decrypt it.

**Where is my data stored?** In a single SQLite file on the machine you run this on (persisted under `/data`). You own the disk and the backups.

**Does it phone home or use analytics?** No. There are no ad trackers and no outbound telemetry. Operator metrics exist only behind an optional, pull-based `/metrics` endpoint that is off by default.

**Is there an API specification?** Yes — a machine-readable OpenAPI 3.1 spec in [`openapi.yaml`](openapi.yaml).

**Do I have to trust the operator?** For confidentiality of your health data, no — that is the point of the zero-knowledge design. The operator does control availability and sees account/device *metadata* (see the boundary above).

**Can I verify a release?** Yes. The container image is signed with keyless [cosign](https://www.sigstore.dev/) and carries SLSA build provenance plus an SBOM attested in both SPDX and CycloneDX; images published after v0.4.7 also rebuild from source to the same digest. Verification covers the image, not what a remote operator actually runs. See [Verifying release integrity](docs/self-hosting.md#verifying-release-integrity).

## Features

- Account registration and login, with bearer session tokens stored only as hashes.
- Encrypted blob upload/download for one account-scoped sync state, with generation-based conflict rejection.
- Device registration, listing, and removal, bounded by a configurable device limit.
- Account recovery: recovery codes and recovery-code-based password reset.
- Optional TOTP two-factor authentication (off until you set an encryption key).
- Wrapped recovery-key package storage for zero-knowledge key recovery.
- Authenticated, permanent account deletion that erases every row the server holds in one transaction.

## Quick start

**Docker Compose (recommended).** Migrate the database once, then start the server:

```bash
docker compose run --rm ovumcy-sync-community migrate
docker compose up --build
```

The baseline publishes on `127.0.0.1:8080` (loopback only) and persists SQLite under `./data`. Every [configuration](#configuration) variable except the dev-only `ALLOW_DEV_PLACEHOLDER_SECRETS` is passed through from your shell or a `.env` file next to `docker-compose.yml`; leave one unset to keep the server default. This builds the image from your checkout; to run a published, signed image instead, add `docker-compose.release.yml` and name the image in `SYNC_IMAGE` — see [Upgrading](docs/upgrading.md#which-image-your-server-runs). For remote or LAN access, put a reverse proxy in front of the loopback port — see [Self-hosting in production](#self-hosting-in-production).

**Docker (without Compose):**

The image runs as the distroless `nonroot` user (uid 65532), so the bind-mounted `./data` must be writable by that uid first (Compose does this in its `init-data-perms` step):

```bash
docker build -t ovumcy-sync-community .
mkdir -p data && sudo chown 65532:65532 data
docker run --rm -v "$(pwd)/data:/data" ovumcy-sync-community migrate
docker run --rm -p 127.0.0.1:8080:8080 -v "$(pwd)/data:/data" ovumcy-sync-community serve
```

**Local (Go toolchain).** The schema must exist first, so `migrate` before `serve`:

```bash
go run ./cmd/ovumcy-sync-community migrate
go run ./cmd/ovumcy-sync-community serve
```

**Connect the Ovumcy app:** open `Backup & sync` → choose `Self-hosted` → enter your HTTPS sync endpoint → prepare the device, save the recovery phrase, then register or sign in on your own server.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `BIND_ADDR` | `:8080` | Address the server listens on |
| `DB_PATH` | `./data/ovumcy-sync-community.sqlite` | SQLite database file |
| `SESSION_TTL` | `720h` | Session token lifetime |
| `SESSION_IDLE_TTL` | `336h` (or `SESSION_TTL` when shorter) | A session with no authenticated request for this long ends before `SESSION_TTL`; `0` disables it; otherwise at least `1m` and at most `SESSION_TTL` |
| `MAX_DEVICES` | `5` | Device rows per account. A row ties a device to its sessions. At the limit a new device is refused with `409 too_many_devices`; on an account with a signed device registry (sync protocol 2) it replaces the device unused for longest instead, which has to sign in again. The setting has no upper bound, but one registry entry holds about 30 devices, fewer as devices are removed over time |
| `REGISTRATION_ENABLED` | `true` | Whether `POST /auth/register` creates accounts; set `false` after creating your account, and registration answers `403 registration_disabled` |
| `MAX_ACCOUNTS` | unset (`0`, no limit) | Most self-hosted accounts registration may create; past it `POST /auth/register` answers `403 account_limit_reached`. Existing accounts and the managed bridge are unaffected |
| `MAX_BLOB_BYTES` | `16777216` | Ciphertext size cap (16 MiB) |
| `AUTH_RATE_LIMIT_COUNT` | `5` | Requests per window, per route, on the credential routes: anonymous auth routes count per client IP, authenticated credential routes (password change, recovery-code regeneration, TOTP, account deletion, and the shared step-up bucket) per account, and `POST /auth/login` also per login identifier across all IPs. With `1` an account that signs in with OPAQUE cannot change its password, which costs two |
| `AUTH_RATE_LIMIT_WINDOW` | `15m` | Credential rate-limit window |
| `MAX_SESSIONS_PER_ACCOUNT` | larger of `10` and 2 × `MAX_DEVICES` | Live sessions per account. A sign-in (login, TOTP challenge, managed-bridge session) past it revokes the account's oldest sessions beyond it, whose tokens then answer `401`. Must be at least `MAX_DEVICES` |
| `SYNC_RATE_LIMIT_COUNT` | `10` | Requests per window, per route and account, on `/sync/devices`, `/sync/recovery-key`, `/sync/registry`, `/sync/registry/delivery`, `/sync/recovery-package`, `/sync/header-log`, `/sync/blob` and `/sync/rekey`. `GET /auth/session`, `GET /sync/capabilities`, and `GET /sync/devices` get 30× this, per account |
| `SYNC_RATE_LIMIT_WINDOW` | `1m` | Sync rate-limit window |
| `METRICS_ENABLED` | `false` | Enables `GET /metrics` |
| `LOG_CLIENT_IP` | `false` | Adds the client address (as the rate limiter resolves it) to each security event log entry; the login is never logged |
| `METRICS_BEARER_TOKEN` | _(unset)_ | Bearer token for `/metrics` (at least 32 bytes); required when `METRICS_ENABLED=true`, rejected otherwise |
| `MANAGED_BRIDGE_TOKEN` | _(unset)_ | Enables the managed-bridge endpoints (leave unset for community use) |
| `ALLOWED_ORIGINS` | _(empty)_ | Explicit CORS allowlist for browser clients; each entry exactly `scheme://host[:port]` as a browser sends it, or startup stops |
| `ALLOWED_HOSTS` | _(empty: any host)_ | Host names the server answers for; any other `Host` gets 403 (DNS-rebinding guard). IP literals and `localhost` always pass that check, but a sign-in with OPAQUE needs them listed when the app uses them. An entry that is not a host name or IP address with an optional port (scheme, path, wildcard, empty label, non-ASCII) stops startup |
| `TRUSTED_PROXY_CIDRS` | _(unset)_ | Reverse-proxy CIDRs whose forwarded client IP is trusted for rate limiting; a public range wider than an IPv4 /12 or an IPv6 /32 fails startup (private, loopback, CGNAT and link-local ranges may be as wide as the range itself) |
| `FIELD_ENCRYPTION_KEY` | _(unset)_ | Hex key (≥32 bytes / 64 hex chars, not all zero) that encrypts the server's sign-in keys and enables the optional TOTP surface. Set it on every server: without it the sign-in keys are stored readable and every start warns. Once set, `serve` does not start without it; keep it apart from the database backup |
| `FIELD_ENCRYPTION_KEY_PREVIOUS` | _(unset)_ | Comma-separated earlier keys, newest first, kept while `FIELD_ENCRYPTION_KEY` is rotated; each follows the same rules, and it needs `FIELD_ENCRYPTION_KEY` |
| `TOTP_ISSUER` | `ovumcy-sync-community` | Issuer label embedded in `otpauth://` provisioning URIs |
| `LAPSED_ACCOUNT_GRACE_PERIOD` | `1440h` (60d) | Retention window for a managed account after the bridge signals an entitlement lapse, before it is erased; at least `24h` |
| `LAPSED_ACCOUNT_SWEEP_INTERVAL` | `24h` | How often the server itself purges accounts past that window. `0` disables the in-process sweep and leaves `purge-lapsed-accounts` as the only trigger |
| `LAPSED_ACCOUNT_SWEEP_LIMIT` | `0` | Accounts per listing page; each run pages until every eligible account is erased. `0` or unset uses the store's own default page size; a value below `100` is raised to `100`, since each page is one full scan of the accounts table |
| `LAPSED_ACCOUNT_SWEEP_MAX_DELETES` | _(unset)_ | Optional cap on accounts one sweep run erases, a brake against a host clock jumping past the grace period. Unset is unbounded; an explicit `0` stops startup (use a positive number) |
| `INACTIVE_ACCOUNT_RETENTION` | _(unset, off)_ | Erase a self-hosted account and all its data once it has gone this long without a sign-in or authenticated request, checked daily. `0` or unset is off; otherwise at least `720h` (30 days). The count restarts for every account after a sweep gap of more than 72h (server off, clock jump, the setting just enabled), so enabling it never erases on its first run. Managed accounts are never affected |
| `EXPIRED_ROWS_SWEEP_INTERVAL` | `24h` | How often `serve` deletes expired sessions, password-reset tokens, TOTP challenges, and used password proofs, and managed revoke tombstones older than 30 days. `0` disables the in-process sweep |
| `EXPIRED_ROWS_SWEEP_LIMIT` | `0` | Rows per delete batch; each run repeats batches until every expired row is gone. `0` or unset uses the store's own default page size |
| `HTTP_READ_TIMEOUT` | `10s` | Per-request read window; a full `MAX_BLOB_BYTES` upload must fit inside it — widen for large blobs over slow links |
| `HTTP_WRITE_TIMEOUT` | `15s` | Per-request write window; bounds a full blob download the same way |
| `ALLOW_DEV_PLACEHOLDER_SECRETS` | `false` | Throwaway local stacks only: admits a bearer token published as a default in a public dev overlay (ovumcy-managed's `docker-compose.dev.yml`), which startup otherwise refuses; logs a warning while set. Never on a deployment |

TOTP endpoints stay inactive (`503 totp_not_configured`) until `FIELD_ENCRYPTION_KEY` is set; see [docs/self-hosting.md](docs/self-hosting.md#optional-two-factor-authentication) for the 2FA and account-recovery flows.

<details>
<summary><strong>Runtime endpoints</strong> (full list — machine-readable spec in <a href="openapi.yaml"><code>openapi.yaml</code></a>)</summary>

- `GET /healthz` liveness · `GET /readyz` readiness · `GET /metrics` optional Prometheus endpoint
- `POST /auth/register` · `POST /auth/login`
- `POST /auth/opaque/register` · `POST /auth/opaque/start` first request of a registration and of a sign-in with OPAQUE (RFC 9807), in which the server never sees the password; with a session, the second one is also the first request of every action that asks for the password again, and with a reset token the first one is that of a password reset. The implementation is the project's own and has had no independent review
- `POST /auth/change-password` (auth) · `POST /auth/forgot-password` · `POST /auth/reset-password` · `POST /auth/recovery-code/regenerate` (auth)
- `POST /auth/totp/enroll` (auth) · `POST /auth/totp/verify` (auth) · `POST /auth/totp/disable` (auth) · `POST /auth/totp/challenge`
- `GET /auth/session` (auth) returns `account_id` / `login` / `totp_enabled` · `DELETE /auth/session`
- `DELETE /account` (auth) permanently erases the account and every row it owns
- `GET /sync/capabilities`
- `POST /sync/devices` (auth) attach · `GET /sync/devices` (auth) list · `DELETE /sync/devices/{device_id}` (auth) remove
- `GET /sync/recovery-key` · `PUT /sync/recovery-key`
- `GET /sync/registry` (auth) signed device registry entries from `from_seq` · `GET /sync/registry/delivery` (auth) the epoch key sealed to `device_id` · `GET /sync/recovery-package` (auth) the epoch key sealed to the recovery key. They read sync protocol 2, which `protocol_versions` in `GET /sync/capabilities` lists as `2`
- `GET /sync/header-log` (auth) the signed headers of the newest 1,024 backups from `from_counter`, without times, so a device can check every step between the backup it knows and the stored one. `features` in `GET /sync/capabilities` lists it as `header_log`
- `POST /sync/state` (auth) writes sync protocol 2: registry entries, sealed epoch keys and the blob in one transaction or not at all. A write that brings a blob names the stored one it replaces (`expected_checksum_sha256`). A changed recovery phrase and `start_over` need the current password (and the TOTP code when enrolled). A listed device can also replace the recovery package alone, with its signature over the package it replaces. Once an account has a registry, the protocol 1 writes below answer `409 protocol_2_required`
- `GET /sync/blob` · `PUT /sync/blob`
- `PUT /sync/rekey` (auth) writes the recovery-key package and the blob in one transaction; `expected_generation` is required (`0` = no blob stored yet), a differing package needs the current password (and the TOTP code when enrolled); advertised as `atomic_rekey` in `GET /sync/capabilities`

</details>

## Self-hosting in production

**The Ovumcy app needs HTTPS with a trusted certificate — on a home network too.** The Android app accepts only `https://` sync addresses and refuses plain `http://`, a LAN IP address and port included. The certificate must be one the phone trusts: a publicly trusted one (Caddy obtains one automatically through ACME, see below) or one issued by a CA you installed on the device. A self-signed certificate is refused.

- Put the service behind HTTPS (terminate TLS at a reverse proxy such as Caddy, Nginx, or Traefik).
- Persist the `/data` volume so SQLite survives restarts.
- Set `TRUSTED_PROXY_CIDRS` to your reverse-proxy addresses so auth rate limiting sees real client IPs. The proxy must send `X-Forwarded-For` (`X-Real-IP` is not read); without a trusted proxy every client shares the proxy's single rate-limit bucket.
- Enable `METRICS_ENABLED` only when needed; it requires `METRICS_BEARER_TOKEN`, and `/metrics` should stay internal as well.
- Leave `MANAGED_BRIDGE_TOKEN` unset unless you operate a separate trusted managed-auth service.
- Set `ALLOWED_ORIGINS` whenever a browser client calls the server, including one served from the server's own origin; any request with an unlisted `Origin` answers 403.
- Set `ALLOWED_HOSTS` to the name(s) clients use to reach the server; without it a page on a domain rebound to the server's address can send it same-origin requests.

A ready-to-adapt Caddy edge (which blocks `/metrics` and `/managed/*` publicly). It requires `SYNC_SITE_ADDRESS` — the public hostname Caddy obtains a certificate for — and pins Caddy to a fixed address on its own network (`SYNC_PROXY_IP`, default `172.30.99.10`, inside `SYNC_EDGE_SUBNET`, default `172.30.99.0/24`) and trusts only that address via `TRUSTED_PROXY_CIDRS`. It also drops the base file's `127.0.0.1:8080` host mapping (`ports: !reset []`, Docker Compose 2.24.4 or newer), so nothing on the host reaches the app around Caddy:

```bash
export SYNC_SITE_ADDRESS=sync.example.com
docker compose -f docker-compose.yml -f docker-compose.caddy.yml run --rm ovumcy-sync-community migrate
docker compose -f docker-compose.yml -f docker-compose.caddy.yml up --build
```

See [docs/self-hosting.md](docs/self-hosting.md) for the reverse-proxy, TLS, 2FA, and release-verification details, and [docs/backup-restore.md](docs/backup-restore.md) for an operator restore drill.

> **Native installs.** Outside Docker, `BIND_ADDR` defaults to `:8080`, which listens on every interface. Set `BIND_ADDR=127.0.0.1:8080` and put a TLS reverse proxy in front. The plain-HTTP port is not an address the Ovumcy app can use.

> **Publishing on all interfaces (not for the app).** The baseline binds loopback only. Publishing the plain-HTTP port is for debugging or for a TLS proxy on another host — the Ovumcy app refuses an `http://` address. To do it, add a `docker-compose.override.yml` (auto-loaded) with `ports: !override` — the `!override` tag *replaces* the loopback mapping; a plain `ports:` list would append and double-bind port 8080, failing to start.

## Documentation

- [docs/self-hosting.md](docs/self-hosting.md) — deployment, reverse proxy, TLS, 2FA, release verification
- [docs/examples/reverse-proxy/](docs/examples/reverse-proxy/) — nginx and Traefik edges
- [docs/upgrading.md](docs/upgrading.md) — upgrades, migrations, rollback
- [docs/backup-restore.md](docs/backup-restore.md) — backup and restore drill
- [docs/troubleshooting.md](docs/troubleshooting.md) — common failures and fixes
- [docs/architecture.md](docs/architecture.md) — layers, data model, request flow
- [docs/security/threat-model.md](docs/security/threat-model.md) — assets, adversaries, residual risks
- [docs/security/auth-policy-and-rate-limits.md](docs/security/auth-policy-and-rate-limits.md) — auth policy and every rate-limit bucket
- [docs/security/data-handling.md](docs/security/data-handling.md) — what is stored, for how long, and how it is erased
- [docs/security/logging.md](docs/security/logging.md) — what is and is never logged

## Security

Confidentiality of health data is a property of the client encryption — the server is deliberately blind to payload contents. On top of that, the server is built to be correct about authentication and storage and paranoid about the primitives it owns: bcrypt password/recovery-code hashing, hashed session tokens, AES-256-GCM field encryption for TOTP secrets, enumeration- and timing-safe login and password reset, and per-account rate limiting.

- Design, threat model, and the test-backed invariants: **[SECURITY.md](SECURITY.md)**.
- How it is tested (mutation, fuzz, property, race, and supply-chain scanning): **[TESTING.md](TESTING.md)**.
- Report a vulnerability privately: see [SECURITY.md](SECURITY.md).

## Official Domains

Ovumcy operates only these domains and their subdomains:

- [ovumcy.com](https://ovumcy.com) — the main site and the self-hosted web tracker
- [ovumcy.app](https://ovumcy.app) — the mobile app site
- [ovumcy.cloud](https://ovumcy.cloud) — Ovumcy Cloud, the managed sync service
- [ovumcy.org](https://ovumcy.org) — redirects to ovumcy.com

The source code lives under [github.com/ovumcy](https://github.com/ovumcy). A site on any other domain is not run by Ovumcy, even if it uses the Ovumcy name. To report one that impersonates Ovumcy, email `security@ovumcy.com` (see [SECURITY.md](SECURITY.md#reporting-a-vulnerability)).

## Architecture & tech stack

A single Go binary with a strict layering — transport never touches the database, services never touch HTTP:

```
internal/api  →  internal/services  →  internal/db     (+ internal/security, internal/models)
 (transport)      (AuthService,          (repositories,
                   SyncService)           forward-only migrations)
```

- **Language:** Go 1.27, `net/http`, CGO-free build.
- **Storage:** SQLite in WAL mode; forward-only SQL migrations (explicit `migrate` before `serve`).
- **Runtime image:** multi-stage, distroless, non-root, digest-pinned base images.
- **Supply chain:** cosign-signed image, SLSA provenance, an SBOM attested in both SPDX and CycloneDX, digest-pinned GitHub Actions.

## Advanced: managed bridge

When `MANAGED_BRIDGE_TOKEN` is set, a handful of extra endpoints are enabled — `POST /managed/session` to provision a managed-mode session for an opaque managed `account_id`, `DELETE /managed/accounts/{account_id}` to erase one on account deletion, and `POST /managed/accounts/{account_id}/premium` to record or retract an entitlement-lapse signal, `POST /managed/accounts/{account_id}/sessions/revoke` to revoke every sync session of one, `PUT /managed/accounts/{account_id}/recovery-key` to replace one's wrapped recovery-key package, and `POST /managed/accounts/{account_id}/state-permission` to permit one recovery-phrase change or start-over — intended only for a separate trusted managed-auth service. Most self-hosted operators do not need any of this; leave the token unset and ignore the endpoints.

A lapsed managed account's data is retained for `LAPSED_ACCOUNT_GRACE_PERIOD` (default 60 days) and then erased by the server itself, every `LAPSED_ACCOUNT_SWEEP_INTERVAL` (default 24h) — so the retention window holds without an operator scheduling anything. The `purge-lapsed-accounts` CLI subcommand does the same work on demand and remains available; both triggers are idempotent and safe to run together, and setting the interval to `0` leaves the subcommand as the only one. See [docs/self-hosting.md](docs/self-hosting.md#entitlement-lapse-cleanup) for the operator workflow.

## Development

```bash
go test ./...
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
```

Project layout:

- `cmd/ovumcy-sync-community` — entrypoint (`migrate`, `serve`, `healthcheck`, `purge-lapsed-accounts`, `replace-sign-in-keys`)
- `internal/api` — HTTP transport, handlers, response mapping
- `internal/services` — domain logic (`AuthService`, `SyncService`)
- `internal/db` — persistence, repositories, forward-only migrations
- `internal/models` — transport-free domain types
- `internal/security` — password hashing, tokens, field encryption
- `internal/config` — runtime configuration from the environment

CI runs staticcheck, `go vet`, golangci-lint, race-enabled tests with coverage, and a Docker runtime smoke on every push and pull request; a dedicated security workflow runs `gosec`, `govulncheck`, gitleaks, and Trivy scans, with CodeQL, native fuzzing, and mutation testing in their own lanes. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started.

## Releases & license

This README tracks the `main` branch. Tagged versions and release notes are on the [Releases](https://github.com/ovumcy/ovumcy-sync-community/releases) page; the signed, provenance-carrying artifact is the container image on [GHCR](https://github.com/ovumcy/ovumcy-sync-community/pkgs/container/ovumcy-sync-community). Notable changes are in [CHANGELOG.md](CHANGELOG.md).

Source-available under the **PolyForm Noncommercial License 1.0.0** — view, self-host, use, and modify for any noncommercial purpose, and share noncommercially. Commercial use is not granted; contact Ovumcy for a commercial license. See [LICENSE](LICENSE). Third-party dependency licenses are listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
