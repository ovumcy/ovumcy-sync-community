# Self-Hosting Guide

This repository is designed for a simple self-hosted baseline:

- one instance;
- one SQLite database;
- one persistent data volume;
- HTTPS terminated at the edge.

It is intended to be used with the [Ovumcy app](https://github.com/ovumcy/ovumcy-app) in `Self-hosted` sync mode.

## What Self-Hosting Means For Ovumcy App

When you self-host `ovumcy-sync-community`, you are operating the optional encrypted sync server for the Ovumcy app.

In the app, users can:

- prepare a device for encrypted sync;
- save a recovery phrase locally;
- register or sign in against their own server;
- upload encrypted sync state;
- restore encrypted sync state on another device.

Core tracking in the Ovumcy app still remains local-first. This server is for optional sync and recovery transport, not for normal day-to-day product use.

## Minimum Deployment Shape

1. Run `ovumcy-sync-community` behind a reverse proxy such as Caddy, Nginx, or Traefik.
2. Persist `/data` so SQLite survives container restarts.
3. Expose the service only through HTTPS with a certificate the phone trusts — on the public internet and on a home network alike (see "TLS Is Required For The Mobile App").
4. Keep `MANAGED_BRIDGE_TOKEN` empty unless you operate a separate trusted managed-auth service. When set it must be at least 32 bytes (`openssl rand -hex 32`); a shorter token is a startup error, and so is the dev-only default published in ovumcy-managed's `docker-compose.dev.yml` (admitted only with `ALLOW_DEV_PLACEHOLDER_SECRETS=true` on a throwaway local stack).
5. Set `TRUSTED_PROXY_CIDRS` to the reverse proxy's address so auth rate limiting keys on real client IPs. The proxy must send `X-Forwarded-For`; `X-Real-IP` is not read. Without it every client shares the proxy's single rate-limit bucket, so a handful of failed logins locks everyone out for the window. The bundled `docker-compose.caddy.yml` already does this.
6. If you enable metrics, set `METRICS_BEARER_TOKEN` (startup refuses metrics without it) and keep `/metrics` internal.

## Example Reverse Proxy Pattern

- public TLS endpoint: `https://sync.example.com`
- reverse proxy forwards to `http://127.0.0.1:8080`
- the reverse proxy is responsible for certificates, TLS policy, and internet exposure

By default the app sends no `Strict-Transport-Security` header, so the TLS edge must send it (`max-age=31536000`); the example configs under `docs/examples/reverse-proxy` and `deploy/caddy` do. An edge that cannot set it can have the app do it: `HSTS_MAX_AGE=<seconds>` adds the header to every response, and startup refuses it unless you also state that TLS is terminated for every client, either with `TLS_TERMINATED_UPSTREAM=true` (a proxy in front) or by serving TLS from the app itself (below). Unset, no header is sent.

By default this service does not terminate TLS. Never point clients at its raw `http://` port, on the public internet or on a LAN.

### Encrypting The Bridge And Metrics Hop

The managed bridge and `/metrics` authenticate with a static bearer token, so the hop that carries it must be encrypted whenever it crosses a network that is not a single trusted host: use the direct TLS listener below, a WireGuard or other mesh link, or a TLS-terminating sidecar. Plain HTTP is acceptable only on loopback or a host-internal Docker network.

To serve TLS from the app itself, set both `TLS_CERT_FILE` and `TLS_KEY_FILE` (PEM paths inside the container). Setting only one, or pointing at an unreadable or invalid file, stops startup. The listener accepts TLS 1.2 and newer. Add `TLS_CLIENT_CA_FILE` to require a client certificate signed by that CA (mutual TLS), for example for the managed service's bridge client. The container `HEALTHCHECK` then probes over HTTPS on the loopback address; with mutual TLS it presents the server's own certificate, which then has to be signed by the client CA and carry the `clientAuth` extended key usage next to `serverAuth` (most public and ACME certificates carry only `serverAuth`); otherwise replace the healthcheck. A renewed certificate is picked up from disk within a minute, without a restart; a renewal that cannot be loaded keeps the previous certificate in use and logs `tls: the changed TLS_CERT_FILE / TLS_KEY_FILE pair cannot be loaded`. The container healthcheck reads the files itself, so it fails while they are broken and the container turns unhealthy although the server still serves the previous certificate; repair the files before restarting, because startup refuses a pair it cannot load. The same holds for a `*_FILE` secret edited in place: fix it before the next restart.

## Secrets From Files

`MANAGED_BRIDGE_TOKEN`, `METRICS_BEARER_TOKEN`, `FIELD_ENCRYPTION_KEY` and `FIELD_ENCRYPTION_KEY_PREVIOUS` each accept a `_FILE` variant (`MANAGED_BRIDGE_TOKEN_FILE`, `METRICS_BEARER_TOKEN_FILE`, `FIELD_ENCRYPTION_KEY_FILE`, `FIELD_ENCRYPTION_KEY_PREVIOUS_FILE`) naming a file whose content is the value; a trailing newline is dropped. Setting both a variable and its `_FILE` variant, or naming an unreadable or empty file, stops startup, and no error prints the value. With Compose secrets:

```yaml
services:
  ovumcy-sync-community:
    environment:
      MANAGED_BRIDGE_TOKEN_FILE: /run/secrets/managed_bridge_token
      FIELD_ENCRYPTION_KEY_FILE: /run/secrets/field_encryption_key
    secrets:
      - managed_bridge_token
      - field_encryption_key
secrets:
  managed_bridge_token:
    file: ./secrets/managed_bridge_token
  field_encryption_key:
    file: ./secrets/field_encryption_key
```

Leave the plain variable empty (as the base compose does) when using the `_FILE` form.

Keep each secret file, and `TLS_KEY_FILE`, closed to other users. Compose mounts a `file:` secret with the owner and mode it has on the host, and the container runs as uid 65532, so on the host: `sudo chown 65532 secrets/* && sudo chmod 0400 secrets/*`. In Swarm, set `uid: "65532"` and `mode: 0400` on the service's secret, whose default mode is 0444. At startup `serve` logs a `WARNING` naming the variable when its file is accessible to every user; it still starts, and it does not check this on Windows.

### Rotation Schedule

- **Bridge and metrics tokens:** rotate at least every 90 days, and at once when a host, backup or operator account that could read them is lost. Generate a new value, update the server and its one caller (the managed service, or your scraper), and restart; the old value stops working at the restart.
- **TLS listener certificate:** a renewed `TLS_CERT_FILE` / `TLS_KEY_FILE` pair is picked up without a restart (checked at most once a minute). `TLS_CLIENT_CA_FILE` is read only at startup: after changing the client CA, restart the server.
- **`FIELD_ENCRYPTION_KEY`:** a planned rotation re-encrypts stored TOTP secrets under the new key without re-enrolling, through `FIELD_ENCRYPTION_KEY_PREVIOUS` (see "Operational Notes" under Two-Factor Authentication). After a suspected exposure of the key, do not use that path: every 2FA-enabled owner re-enrolls, and the server runs without the old key; the steps are under "Operational Notes" too, because the server's sign-in keys need one command first. Keep the key in a separate secret store, never in the database backup.

## TLS Is Required For The Mobile App

The Android app accepts only `https://` sync addresses. A plain `http://` address is refused, a LAN IP address and port included, so a home setup without TLS fails with a network error.

- **Certificate.** Use a publicly trusted certificate (the Caddy example below obtains one through ACME for a public hostname), or one issued by a private CA you installed on the phone. A self-signed certificate is refused.
- **Home network.** Give the server a hostname and a certificate for it — for example a public domain whose DNS points at the LAN address, with a certificate obtained through the ACME DNS challenge — and enter `https://<that hostname>` in the app.
- **Symptom.** The app reports it cannot reach the server although `curl http://<address>:8080/healthz` answers: see "The app cannot reach a server that answers over http" in [troubleshooting.md](troubleshooting.md).
- **Post-quantum key exchange.** Current Caddy and Traefik releases offer the hybrid key exchange `X25519MLKEM768` by default to TLS 1.3 clients that support it, which keeps a recorded session from being decrypted later by a quantum computer. Never set a curve list (Caddy `curves`, Traefik `curvePreferences`, Nginx `ssl_ecdh_curve`) without `X25519MLKEM768` in it: a list replaces the default rather than adding to it. Older Nginx/OpenSSL builds (before OpenSSL 3.5) do not offer it at all. Check with OpenSSL 3.5 or newer: `echo | openssl s_client -connect sync.example.com:443 -groups X25519MLKEM768 -brief 2>&1 | grep -i group` should print `Negotiated TLS1.3 group: X25519MLKEM768`.

## Recommended Environment Baseline

- `BIND_ADDR=:8080` address the server listens on; the built-in healthcheck probes this address, or loopback when the host part is empty, `0.0.0.0` or `::`
- `DB_PATH=/data/ovumcy-sync-community.sqlite`
- `SESSION_TTL=720h`
- `SESSION_IDLE_TTL=336h` a session with no authenticated request for this long ends before `SESSION_TTL` (unset: the shorter of 336h and `SESSION_TTL`; `0` disables it; a negative value, a positive one under `1m`, or one above `SESSION_TTL` stops startup)
- `MAX_DEVICES=5` device rows per account. At the limit a new device is refused with `409 too_many_devices`; on an account with a signed device registry (sync protocol 2) it replaces the device unused for longest, whose sessions end
- `REGISTRATION_ENABLED=true` whether `POST /auth/register` creates accounts; set it to `false` after creating your account (step 10 of the setup flow below), and every later registration answers `403 registration_disabled` without hashing a password. Sign-in, sync and the managed bridge are unaffected; a value Go's `strconv.ParseBool` rejects (anything but `true`/`false`/`1`/`0` and their `t`/`f` spellings) stops startup
- `MAX_ACCOUNTS` (unset or `0`: no limit, as before) the most self-hosted accounts `POST /auth/register` may create while registration is open. Past it, registration answers `403 account_limit_reached` and stores nothing, whether or not the login is taken; existing accounts keep signing in and syncing, and the managed bridge is neither counted nor gated. A negative or non-numeric value stops startup. The count is of accounts ever created: a slot is freed only when an account is erased, never by a logout or an expired session. Lowering it below the current count blocks new registrations but never removes an account
- `MAX_BLOB_BYTES=16777216` largest ciphertext blob accepted, at most 67108864 (64 MiB; a transfer peaks near 7x its size in memory, so a larger value stops startup). At most 4 blob uploads or downloads are processed at once, server-wide, and at most one per account: an account's second transfer (`PUT` / `GET /sync/blob`, `PUT /sync/rekey` or `POST /sync/state`) while its first is still in progress or waiting answers `503 blob_transfer_busy` at once, so a few accounts cannot hold every slot; any further transfer from another account waits for a free slot for at most a quarter of the shorter of `HTTP_READ_TIMEOUT` / `HTTP_WRITE_TIMEOUT` (never over 2 s), then answers `503 blob_transfer_busy` with `Retry-After` set to `SYNC_RATE_LIMIT_WINDOW` / `SYNC_RATE_LIMIT_COUNT` rounded up, at least 2 (6 at the defaults), the sync budget's average rate (the refusal is metered by the sync rate limit, whose per-account bucket `GET` and `PUT /sync/blob` share and `PUT /sync/rekey` has to itself). A transfer that does get a slot has spent its wait out of those timeouts: at most a quarter of the window. A max-size upload holds about 7× `MAX_BLOB_BYTES` of memory while it is processed (a download about 4×), so plan for roughly 28× `MAX_BLOB_BYTES` of blob work, about 450 MiB at the default, on top of the process baseline. A `POST /sync/state` may carry 4 MiB of signed objects beside its blob, or up to 44 MiB when a device sends its whole device list again, one such request at a time server-wide; by the same ratio allow about 300 MiB more for them; lower `MAX_BLOB_BYTES` on a small host
- The stock `docker-compose.yml` also caps the container: `SYNC_MEM_LIMIT=2560m` (memory, the `/tmp` tmpfs included), `SYNC_CPUS=1` and `SYNC_PIDS_LIMIT=256`, and sets the Go runtime's soft ceiling `GOMEMLIMIT` from `SYNC_GOMEMLIMIT=2GiB`, each read from the shell or the `.env` file next to the compose file. The memory cap covers 28× the blob size plus headroom up to the 64 MiB `MAX_BLOB_BYTES` ceiling, so no accepted `MAX_BLOB_BYTES` ends in an out-of-memory kill; a small host lowers `SYNC_MEM_LIMIT` together with `MAX_BLOB_BYTES` and keeps `SYNC_GOMEMLIMIT` near 80% of it. Docker refuses a `cpus` value above the host's CPU count, so the default is 1; raise `SYNC_CPUS` on a larger host. Another runner (plain `docker run`, Kubernetes) sets its own limits
- `AUTH_RATE_LIMIT_COUNT=5` requests per window on the credential routes, keyed on the client IP for the public auth surface and on the account for authenticated credential routes (password change, recovery code, TOTP, account deletion, step-up). Not below `2`: a password change of an account that signs in with OPAQUE costs two
- `AUTH_RATE_LIMIT_WINDOW=15m` (at most `24h`; longer stops startup)
- `MAX_SESSIONS_PER_ACCOUNT` (unset: the larger of 10 and twice `MAX_DEVICES`) live sessions one account may hold. Each sign-in (password login, TOTP challenge completion, managed-bridge session) that would exceed it revokes the account's expired, then oldest-created sessions beyond it in the same transaction, so that device's next request answers `401` and it signs in again. Startup refuses a value below `MAX_DEVICES`; keep it well above, since at equality one device's re-login signs another out
- `SYNC_RATE_LIMIT_COUNT=10` requests per window, per account, on the `/sync/devices`, `/sync/recovery-key`, `/sync/registry`, `/sync/registry/delivery`, `/sync/recovery-package`, `/sync/header-log`, `/sync/blob` and `/sync/rekey` routes. The authenticated read-only routes — `GET /auth/session`, `GET /sync/capabilities`, `GET /sync/devices` — get 30× this budget per account (300/min at the default), because they answer from state the caller's session already owns and a client calls them on screen focus rather than on a timer. `GET /healthz` and `GET /readyz` are never rate-limited, so a container healthcheck or uptime monitor polling on a fixed interval can never be throttled into reporting an outage
- `SYNC_RATE_LIMIT_WINDOW=1m` (at most `24h`; longer stops startup)
- `METRICS_ENABLED=false`
- `LOG_CLIENT_IP=false` set `true` to add the client address (as the rate limiter resolves it) to each security event log entry; see [docs/security/logging.md](security/logging.md)
- `METRICS_BEARER_TOKEN=` bearer token for `GET /metrics` (at least 32 bytes, e.g. `openssl rand -hex 32`); required when `METRICS_ENABLED=true`
- `TRUSTED_PROXY_CIDRS=` set this to your reverse-proxy IP or CIDR when you want forwarded client IPs to participate in auth rate limiting
- `ALLOWED_ORIGINS=` explicit origin allowlist; set it whenever a browser client calls the server, including one served from the server's own origin — any request with an unlisted `Origin` answers `403 origin_not_allowed`. Each entry must be exactly `scheme://host[:port]` as a browser sends it (http or https, lower-case host, no default port, e.g. `https://app.example.com`); `null`, `*`, a path or trailing `/`, a query, a fragment or userinfo stops startup
- `ALLOWED_HOSTS=` comma-separated host names the server answers for, without scheme (e.g. `sync.example.com`). A bare name admits any port; `name:port` admits only that port, as the client sends it (a default port is never sent, so `name:80` / `name:443` stops startup; list the bare name). An entry that is neither (with a scheme, path, wildcard or non-ASCII character) stops startup rather than never matching, and a set value that lists no host (`,`) stops startup instead of switching the check off; leave the variable unset to disable it. Set it on any server reachable from a browser's network to block DNS rebinding — a request for any other `Host` answers `403 host_not_allowed`. An IP-literal or `localhost` Host always passes, so the healthcheck needs no entry; behind a reverse proxy that rewrites `Host`, list the name the proxy sends. The sign-in with OPAQUE also compares the server name that the app connected to, and there an address (`192.168.1.5`, `[2001:db8::5]`) or `localhost` must be listed too: list every name and address that people type into the app, or it gets `403 server_name_not_allowed`. Without the variable the server cannot check that name and accepts any
- `FIELD_ENCRYPTION_KEY=` optional hex-encoded master key (>=32 bytes / 64 hex chars) that encrypts the server's own sign-in keys and enables the TOTP second-factor surface. Set it on every server: without it 2FA is off, the sign-in keys are stored readable, and every start warns. Once set, `serve` does not start without it (see *Optional Two-Factor Authentication* below)
- `FIELD_ENCRYPTION_KEY_PREVIOUS=` optional comma-separated hex keys, newest first, that stored TOTP secrets and the server's sign-in keys may still be encrypted under while the key is rotated; requires `FIELD_ENCRYPTION_KEY` (see *Operational Notes* below)
- `TOTP_ISSUER=ovumcy-sync-community` optional label embedded in `otpauth://` provisioning URIs so authenticator apps know which instance the secret belongs to
- `PASSWORD_RESET_TOTP_DELAY=48h` how long a recovery-code reset of a TOTP-enrolled account, sent without a current TOTP code, is held before it applies (accepted range 24h to 720h; a value outside it stops startup). When it applies it turns 2FA off, so the next reset is held only once the owner has enrolled again. The owner can cancel the held reset from a signed-in session with the password and a current TOTP code.
- `LAPSED_ACCOUNT_GRACE_PERIOD=1440h` (60 days) how long a managed account's data is kept after the managed bridge signals an entitlement lapse, before it is erased (at least `24h`); irrelevant unless you run the managed bridge (see *Entitlement-Lapse Cleanup* below)
- `LAPSED_ACCOUNT_SWEEP_INTERVAL=24h` how often `serve` purges accounts past that window on its own; `0` disables the in-process sweep and leaves `purge-lapsed-accounts` as the only trigger. `LAPSED_ACCOUNT_SWEEP_LIMIT` sets the accounts per listing page; each run pages until every eligible account is erased (`0` or unset = store default; below `100` it is raised to `100`, since each page is one full scan of the accounts table). `LAPSED_ACCOUNT_SWEEP_MAX_DELETES` optionally caps the accounts one run erases (unset = unbounded; `0` stops startup)
- `INACTIVE_ACCOUNT_RETENTION` (unset = off) erases a self-hosted account, with every row it owns, once it has gone this long without a sign-in, an authenticated request, or a device, blob or recovery-key write; `serve` checks once a day, starting ten minutes after boot. When set it must be at least `720h` (Go durations have no day unit: `2160h` is 90 days). The owner gets no warning before the erase, so pick a window longer than any normal gap in use and say so to the people on your server; unsetting it is the rollback, effective on restart (under Compose, recreate the container with `docker compose up -d`: `docker compose restart` keeps the old value). The count only runs while the sweep runs: when more than 72 hours passed since its previous run (the server was off, its clock jumped forward, a backup was restored, or the setting was just enabled), that run restarts every self-hosted account's count from itself and erases nothing, logging one line saying so. Enabling the setting therefore never erases on its first run, and a long outage never costs anyone an account. Accounts that existed before the upgrade count as active from the upgrade on
- `EXPIRED_ROWS_SWEEP_INTERVAL=24h` how often `serve` deletes expired sessions, password-reset tokens, TOTP challenges, and used password proofs, and managed revoke tombstones older than 30 days. Expiry is already enforced at use time on every read path, so this is data minimization, not a security switch; `0` disables the sweep. `EXPIRED_ROWS_SWEEP_LIMIT` sets the rows per delete batch; each run repeats batches until the backlog is gone (`0` or unset = store default)
- `HTTP_READ_TIMEOUT=10s` / `HTTP_WRITE_TIMEOUT=15s` per-request read/write windows. A full `MAX_BLOB_BYTES` transfer must fit inside them — at the defaults a 16 MiB blob travels as base64 JSON (about 21.3 MiB on the wire), which needs roughly 2.2 MB/s of client bandwidth — so widen both on deployments syncing large blobs over slow links; zero is rejected (a zero `net/http` timeout means no timeout at all)

Adjust limits only when you understand the tradeoff between usability and abuse resistance.

## Basic Setup Flow In Ovumcy App

1. Deploy this service and put it behind HTTPS.
2. Run `ovumcy-sync-community migrate` once for the target database or volume.
3. Start `ovumcy-sync-community serve`.
4. Open the Ovumcy app and go to `Backup & sync`.
5. Choose `Self-hosted`.
6. Enter your sync endpoint, for example `https://sync.example.com`.
7. Prepare the device and save the recovery phrase somewhere safe.
8. Create an account on your own server or sign in to an existing one.
9. Run encrypted sync from the app.
10. Set `REGISTRATION_ENABLED=false` and restart the server, so nobody else who finds the URL can create an account on it. Set it back to `true` only for as long as you need to add another account.

## Optional Caddy Compose Example

The repository also includes `docker-compose.caddy.yml` and `deploy/caddy/Caddyfile` as a reference edge setup.

Use it like this:

```bash
export SYNC_SITE_ADDRESS=sync.example.com
docker compose -f docker-compose.yml -f docker-compose.caddy.yml run --rm ovumcy-sync-community migrate
docker compose -f docker-compose.yml -f docker-compose.caddy.yml up --build
```

The example is intentionally conservative:

- it reverse-proxies the sync service;
- it refuses to start without `SYNC_SITE_ADDRESS`: set it to the public hostname, and Caddy obtains a certificate and serves HTTPS. There is no default, because a bare port such as `:80` would serve plain HTTP;
- it blocks `/metrics` and `/managed/*` at the public edge. The managed bridge's one caller reaches the service over the private network, never through the public edge;
- it is still only a baseline and must be adapted to your TLS policy.

## Optional Two-Factor Authentication

`ovumcy-sync-community` supports optional TOTP (RFC 6238) as a second factor on top of the account password. 2FA is **off by default**: the relevant endpoints all return `503 totp_not_configured` until you set a server-wide master key.

### Enabling

1. Generate a 32-byte master key and place it in the environment as 64 hex characters:

   ```bash
   openssl rand -hex 32
   ```

2. Set `FIELD_ENCRYPTION_KEY` to that hex string. A key whose bytes are all zero (for example 64 `0` characters copied from a template) stops the server at startup with an error naming the variable; replace it with a generated key. So does a key with fewer than 16 distinct byte values while no account has a stored 2FA secret. While one has, the server starts and warns on every start instead; follow "Rotating `FIELD_ENCRYPTION_KEY`" below then, because the next start after the last such secret is gone is refused again. Optionally override `TOTP_ISSUER` (default `ovumcy-sync-community`); the issuer label is what authenticator apps display next to the account.

3. Restart the server. The TOTP endpoints (`/auth/totp/{enroll,verify,disable,challenge}`) become live; password-only login still works for accounts that have not opted in.

After that, any owner who opens *Account Security* in the Ovumcy app can enroll an authenticator app. Login on a 2FA-enabled account returns a short-lived challenge handoff instead of a session; the app drives the 6-digit prompt and completes the challenge to receive a real session.

### What The Server Stores

- TOTP secrets are AES-256-GCM encrypted with an HKDF-SHA256-derived key. The ciphertext lives in `accounts.totp_secret_encrypted` and is AEAD-bound to the account id, so a database-level row swap cannot decrypt one account's secret into another.
- Each successful verification advances `accounts.totp_last_used_step` atomically; the same step cannot be replayed, and only the current and the previous step are accepted.
- Login second-factor challenges are persisted only as SHA-256 hashes in `totp_challenges`, expire after 5 minutes, and are single-use.

### Operational Notes

- **Treat `FIELD_ENCRYPTION_KEY` as a long-lived secret.** Keep it in a separate secret store, never in the database backup: a backup holding both opens every stored TOTP secret and the server's sign-in keys. Replacing it without the steps below leaves every stored TOTP secret unreadable, forces every 2FA-enabled owner to re-enroll, and stops the next start with `sign_in_keys_locked` (see [troubleshooting.md](troubleshooting.md)).
- **The server's sign-in keys.** The first start makes keys for a sign-in with OPAQUE (RFC 9807) and stores them in the database, encrypted under `FIELD_ENCRYPTION_KEY`. No app uses that sign-in yet. Whoever holds these keys and a copy of the database can guess passwords of accounts that sign in with OPAQUE, so on a server without the variable set it and restart: that start encrypts them. Older copies of the database still hold them readable; destroy those.
- **Rotating `FIELD_ENCRYPTION_KEY`.** Generate a new key (`openssl rand -hex 32`), set it as `FIELD_ENCRYPTION_KEY`, and move the old value into `FIELD_ENCRYPTION_KEY_PREVIOUS` (comma-separated when more than one earlier key may still be in use, newest first; each is held to the same rules as the current key, except that one with too few distinct byte values only logs a warning, and the variable needs `FIELD_ENCRYPTION_KEY` set). Restart. That start encrypts the server's sign-in keys under the new key. A stored TOTP secret is read under the current key first, then each previous key; an account whose secret was read under a previous key is re-encrypted under the current key on its next successful code check (login challenge or a step-up; a disable clears the secret instead). An account that never verifies a code keeps its old ciphertext, so keep the previous key listed until you are sure every enrolled owner has verified once, then remove it. `/metrics` counts each secret read under a previous key (`ovumcy_sync_community_totp_secret_previous_key_total{result="read"}`) and its re-encryption (`reencrypted`, `reencrypt_failed`); an owner who has not signed in since the rotation does not show there yet. **This is for planned rotation only.** Re-wrapping changes the key a secret is stored under, not the TOTP seed itself, so a seed an attacker already read with the old key still produces valid codes. After a suspected exposure see the next point. Rolling back needs care: an older build knows only one key, so with the new key it cannot read values that have not been re-encrypted, and with the old key it cannot read values that have. Roll back only before any owner has verified a code since the rotation, or restore the database from a backup taken before it. If no configured key opens a stored secret, that account fails closed with `503 totp_not_configured`, as before.
- **After a suspected exposure of `FIELD_ENCRYPTION_KEY`.** Stop the server and set a new key.
  1. If nobody else can have a copy of the database, run `ovumcy-sync-community replace-sign-in-keys -confirm` once with the old value in `FIELD_ENCRYPTION_KEY_PREVIOUS`: it encrypts the present sign-in keys under the new key and adds a new set. If a copy may be out as well, run it without the old value and with `-delete-lost` added: it deletes the old sets, and every account that signs in with OPAQUE has to reset its password with the recovery code (none does yet). If a reset is held at that time, that is the code shown at that reset, once it has taken effect ([troubleshooting.md](troubleshooting.md)).
  2. Remove `FIELD_ENCRYPTION_KEY_PREVIOUS`, start the server, and have every 2FA-enabled owner re-enroll.
- **The code window is two 30-second steps.** A code is accepted in its own step and the one after it (the previous step's code is still valid), so a code lives for at most about 60 seconds, and each step can be used once. A phone whose clock runs ahead of the server's by more than a few seconds is refused until it is resynchronised.
- **Never log the key, the otpauth provisioning URIs, raw codes, or raw challenge ids.** The server already redacts these; if you add custom logging, keep them out.
- **2FA is per account, not server-wide.** Even after you set the env var, individual owners must explicitly enroll. Existing accounts continue to log in with password only until they opt in.
- **The key cannot be removed again.** The server's sign-in keys are encrypted under it, so `serve` does not start without it. To run without 2FA, keep the key set and have owners disable 2FA on their accounts.

## What The Operator Can See

The server operator can see:

- the account login chosen on that self-hosted server;
- the existence of accounts and sessions;
- device count, and device labels for an account without a signed device registry;
- blob generation, size, checksum, and timestamps;
- wrapped recovery-key package metadata;
- the signed device registry once an app stores one: device ids, public keys, removed devices and the order of the changes, with device names encrypted;
- for an account with that registry, the public headers of its newest 1,024 backups: which device made each one and in what order, without times;
- whether an account has 2FA enabled, the encrypted TOTP secret blob, and hashes of any in-flight TOTP login challenges (never the secret in plaintext, never raw codes).

The operator cannot read from this server alone:

- plaintext cycle or symptom data;
- notes or health history content;
- recovery phrases;
- client master keys.

## Upgrading And Rolling Back

The commands for both, and how to tell which image your server runs, are in [upgrading.md](upgrading.md).

Upgrading is the ordinary path: name the new image (`SYNC_IMAGE` with `docker-compose.release.yml`), pull it, run `migrate`, start `serve`. The stock `docker-compose.yml` alone builds from the checkout, so there an upgrade is a new checkout and `docker compose build` instead of a pull. A database behind the binary is just a pending-migration state, and `migrate` resolves it.

**Rolling the binary back is not symmetric.** Migrations only move forward — there is no down-migration in this service — so once a newer build has migrated the database, an older build cannot interpret the schema on disk.

From the first release after v0.3.0 on, a binary started against a database carrying migrations it does not embed refuses to run. `serve` aborts before it opens a listener, and `migrate` refuses too, both naming the migration in question:

```
database schema is ahead of this binary: schema_migrations records migration(s)
0009_example.sql that this build does not embed; deploy the build that applied
them, or restore the database backup taken before that upgrade
```

This is deliberate. The check previously compared how many migrations had been applied against how many the binary embedded, so a rolled-back binary passed it and served traffic against a schema it did not understand — reading and writing rows whose shape had changed under it. Refusing to start is the safe outcome; a downgraded binary quietly serving is not.

**v0.3.0 and earlier still have the old check.** Started on a database a later build migrated, v0.3.0 passes it, serves, and writes on a schema it does not know. Never start v0.3.0 on a migrated volume: a rollback to it is always the restore below.

The same comparison also runs on every `GET /readyz`, so it covers a process that is *already* running. If a newer image migrates the volume while an older `serve` still holds it, that older process turns not-ready instead of continuing to look serviceable. The container `HEALTHCHECK` probes `/readyz`, so this shows up as an unhealthy container. `GET /healthz` is unaffected — it answers `200` from a constant and is the right target for a proxy or uptime check that only needs to know the process is up.

So a rollback is a *pair*: the older image **and** the database backup taken before the upgrade.

1. Stop the service.
2. Restore the pre-upgrade database backup (see [backup-restore.md](backup-restore.md)).
3. End the sessions and password resets that the backup brought back: a session revoked since then would work again (step 4 of the [rollback procedure](upgrading.md#rollback-procedure)).
4. Name the older image in `SYNC_IMAGE` and pull it (or check out the older tag and build it), then start it against that restored database. `docker compose up -d` without this starts the newer build again.

Any data written after the upgrade is not in that backup. If losing it is unacceptable, the way forward is to fix the problem on the newer build rather than to roll back — restoring the older schema necessarily discards writes that only the newer schema can hold.

Practical consequence: **take the backup before you run `migrate`, not after.** It is the only thing that makes a rollback possible.

## Backup Guidance

Back up the SQLite file and its volume as sensitive metadata-bearing infrastructure.

- The database does not contain plaintext health payloads.
- It does contain account identifiers, device metadata, wrapped recovery-key packages, and ciphertext blobs.

At minimum:

1. take a WAL-safe copy: an atomic volume snapshot, a copy with the service stopped, or SQLite's `VACUUM INTO` while it runs — never separate copies of the `.sqlite`, `-wal` and `-shm` files of a running service;
2. back up the `/data` volume;
3. protect backups as sensitive operational artifacts.

See [backup-restore.md](backup-restore.md) for a simple restore drill and operator checklist.

## Verifying Release Integrity

The container image is signed with [Sigstore](https://www.sigstore.dev/) keyless signing (no
long-lived keys to manage) and carries SLSA build provenance plus an SBOM in both SPDX and
CycloneDX. Verifying the image before you run it confirms it was built by this repository's CI from
this source and was not tampered with in transit. (Images published before this was in place may not
yet carry these assets.)

The published image is cosign-signed and carries build provenance. **Verification requires cosign v3 or newer** — the signatures are published as Sigstore bundle v0.3 referrers, which cosign 2.x does not look for and therefore cannot see:

```bash
cosign verify ghcr.io/ovumcy/ovumcy-sync-community:<tag> \
  --certificate-identity-regexp '^https://github.com/ovumcy/ovumcy-sync-community/\.github/workflows/docker-image\.yml@refs/(heads/main|tags/v.+)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### Attestations

Three attestations are published against the image digest: the build provenance and one SBOM per
format. `gh attestation verify` checks one at a time, selected by predicate type — it enforces
`https://slsa.dev/provenance/v1` unless you pass `--predicate-type`, so a bare invocation verifies
the provenance and says nothing about either SBOM. Run all three to cover all three:

```bash
# Build provenance — how and from what source the image was built.
gh attestation verify oci://ghcr.io/ovumcy/ovumcy-sync-community:<tag> \
  --repo ovumcy/ovumcy-sync-community

# SPDX SBOM — what is inside the image.
gh attestation verify oci://ghcr.io/ovumcy/ovumcy-sync-community:<tag> \
  --repo ovumcy/ovumcy-sync-community \
  --predicate-type https://spdx.dev/Document/v2.3

# CycloneDX SBOM — the same inventory, for tooling that reads CycloneDX.
gh attestation verify oci://ghcr.io/ovumcy/ovumcy-sync-community:<tag> \
  --repo ovumcy/ovumcy-sync-community \
  --predicate-type https://cyclonedx.org/bom
```

Both SBOMs describe the same image, so verifying whichever format your scanner or policy engine
ingests is enough — they are published as a pair only so that neither consumer has to convert a
document out of the signature that covers it.

To read an inventory rather than only check it, ask for the verified predicate back:

```bash
gh attestation verify oci://ghcr.io/ovumcy/ovumcy-sync-community:<tag> \
  --repo ovumcy/ovumcy-sync-community \
  --predicate-type https://cyclonedx.org/bom \
  --format json --jq '.[].verificationResult.statement.predicate' > sbom.cyclonedx.json
```

Take the SBOM from that output rather than from a separate download: it is the copy the verification
just covered.

Two notes on the `oci://` form: resolve the tag to a digest yourself if you want to pin what you
verified, and log in to `ghcr.io` first — `gh attestation verify` reads the image reference through
your container registry credentials.

CI runs every `cosign verify` and `gh attestation verify` command above, as written, against each
image it publishes (`scripts/verify-release-docs.sh`), so a command that stops working fails the
build rather than your verification.

### Rebuilding the image yourself

Every image published after v0.4.7 is reproducible: building the same commit with the same pinned
BuildKit gives the same image index digest. CI publishes an image only after a second build on a
separate runner arrived at that digest, and each release's notes list it. To check it yourself, with Docker, git and `jq`:

```bash
git clone --config core.autocrlf=false https://github.com/ovumcy/ovumcy-sync-community && cd ovumcy-sync-community
git checkout v<version>
docker buildx create --name ovumcy-repro --driver docker-container \
  --driver-opt image=moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c
VERSION=v<version> BUILDER=ovumcy-repro bash scripts/reproducible-build.sh rebuild
docker buildx imagetools inspect ghcr.io/ovumcy/ovumcy-sync-community:<version>
```

The `index` digest in `rebuild/digests.txt` must equal the `Digest:` the last command prints, which
is the digest `cosign verify` above checked. The build fetches modules through the Go proxy and
checks each against `go.sum`; base images are pinned by digest. The clone keeps line endings as
committed: a checkout that converts them to CRLF (Git for Windows' default) changes files compiled
into the binary, and the digest with them.

### What verification does not prove

Verification proves what an image is, not what a server runs. A signature, provenance and a
matching rebuild show that an image digest was built from this repository's source at a given
commit. Nothing lets you attest what a remote operator actually runs: whether it is that image,
unmodified, with which configuration. If you use a server someone else operates, the protection of
your health data comes from the zero-knowledge design — the server never holds it in plaintext — not
from release verification.

## Account Deletion

`DELETE /account` lets an authenticated owner permanently erase their own account and every row this server holds for it: sessions, devices, the encrypted sync blob, the wrapped recovery-key package, the signed device registry with its sealed keys and backup headers, any pending password reset token, and any pending TOTP login challenge. The bridge purge and the lapsed sweep erase a managed account the same way, except that one with a stamped revoke keeps a single row: its id and the newest revoke time (`managed_revoke_tombstones`). This exists for Google Play data-deletion compliance and general privacy hygiene.

Operational notes:

- The delete is irreversible. There is no soft-delete, undo window, or server-side recovery once the transaction commits — the only way back is restoring the whole `/data` volume from a backup taken before the delete, which would also roll back every other account's state in the same restore.
- The request carries the session (`Authorization: Bearer <session token>`) and the account's current password in the body (`{"current_password": "..."}`; an account with two-factor authentication enabled also sends its current TOTP code as `"code"`), so a stolen session alone cannot erase the account; a wrong password returns `401 invalid_current_password`. Managed accounts have no password, so a managed session gets `403 managed_account_delete_via_bridge`: they are erased only by the managed-bridge purge (`DELETE /managed/accounts/{account_id}`). The server only ever erases the account behind that session; there is no request field that can name a different account, so a stolen or forged request cannot be used to erase someone else's data.
- The endpoint is idempotent at the account-data level: once an account is gone, a request that could somehow still prove ownership of it would be a no-op rather than an error. In practice a repeat call with the same bearer token gets `401 unauthorized` instead, because the session itself was deleted along with the account — the same outcome ("this account's data does not exist") either way.
- This is a one-account operation. It does not touch, rate-limit, or otherwise affect other accounts on the same server.

## Managed Bridge Note

`POST /managed/session` exists only for a separate trusted managed-auth service.

- It is not needed for normal self-hosted community usage.
- It should not be exposed as an end-user login flow.
- If you do not run a managed-auth service, leave `MANAGED_BRIDGE_TOKEN` unset.

The same service calls `POST /managed/accounts/{account_id}/sessions/revoke` (no request body, same bearer token) when a managed account's password or second factor changes, or an operator revokes its sessions. It deletes every sync session of that managed account on every device (it is not a single-device logout), so a session minted earlier stops working at once instead of running out its `SESSION_TTL`; the account's devices, encrypted blob and recovery-key package stay, and the next `POST /managed/session` issues a new session. It answers `200 {"status":"sessions_revoked"}` whether or not the account exists or has any session, and it never touches a self-hosted account — one whose id matches gets the same answer and keeps its sessions — so it is safe to repeat. Retrying a call that failed is the managed service's job.

It also calls `PUT /managed/accounts/{account_id}/recovery-key` (same bearer token, a JSON body with the package fields of `PUT /sync/recovery-key`) after it has re-authenticated the owner, to re-key a managed account's recovery phrase: a managed session can store only a first recovery-key package, so this is the only route that replaces one. The package is validated exactly as on the session route; sessions, devices and the encrypted blob stay. It answers `200 {"status":"recovery_key_replaced"}` and is safe to repeat. Exactly one precondition is required; a body with neither (or both) answers `400 invalid_recovery_package` and nothing is written. `expected_phrase_fingerprint_hex` (the fingerprint of the package being replaced) makes the replace a compare-and-swap: a stored package with another fingerprint, one stored or changed concurrently under the same fingerprint, or none, answers `409 recovery_key_conflict` and nothing is written; re-read and retry. `expect_absent: true` makes it a first put instead: a stored package answers the same `409` and is left as it is. An unknown account and a self-hosted account whose id matches both answer `404 managed_account_not_found`, and a self-hosted account's package is never written.

With `POST /managed/accounts/{account_id}/state-permission` (same bearer token) the service lets a re-authenticated owner change the recovery phrase or start over on sync protocol 2, where a self-hosted account uses its password. The answer carries a one-time token, valid for 10 minutes, that the owner's app sends with `POST /sync/state`. After you restore an older database backup, a managed account whose signed device registry got shorter accepts writes again once one of its devices has sent the whole registry, or after such a start-over.

## Entitlement-Lapse Cleanup

This section only applies if you run the managed bridge (`MANAGED_BRIDGE_TOKEN` set). Plain self-hosted/community accounts are entirely unaffected — they can never carry the lapse marker described below.

When a managed account's subscription lapses, the separate managed-auth service calls `POST /managed/accounts/{account_id}/premium` with `{"active": false, "as_of": "<RFC 3339>"}`; a signal without `as_of` is refused with `400 invalid_entitlement_signal`. This server responds by:

1. Clearing `premium_active` and recording the lapse timestamp.
2. Immediately revoking every still-valid session the account holds — no entitlement, no sync, from that moment on. Any session that slips past the revocation is refused on every device, recovery-key and blob route with `403 sync_disabled`.
3. Leaving the account's encrypted data (`encrypted_blobs`, the wrapped recovery-key package, devices) exactly where it is.

From then on `POST /managed/session` answers `409 managed_account_lapsed`: a delayed or retried mint can never reverse a lapse. The way back is `{"active": true, "as_of": "<RFC 3339>"}`, accepted only when `as_of` is strictly newer than the lapse; the next mint then restores `premium_active`. A signal older than one already applied answers `409 stale_entitlement_signal` and changes nothing.

A lapse lives on the account row, so it does not outlast the account: a signal for an account this server does not hold (never minted, or already erased) stores nothing, and the next mint creates the account unlapsed. The managed caller must re-send the entitlement state after such a mint; this server cannot enforce that.

The retained data is erased only after `LAPSED_ACCOUNT_GRACE_PERIOD` (default 60 days) has elapsed.

`serve` does this itself, every `LAPSED_ACCOUNT_SWEEP_INTERVAL` (default `24h`), starting ten minutes after boot (or one interval, if shorter), so a server restarted more often than the interval still sweeps. Nothing to schedule: the retention window the paragraph above promises is enforced by the running server, not by an operator remembering to wire a timer. `LAPSED_ACCOUNT_SWEEP_LIMIT` sets the page size a run lists candidates in, and every run pages until it has erased each eligible account (unset uses the store's default page size). Because a run erases every account past the window, a host clock that jumps forward past the grace period would erase every in-grace lapsed account in one run; `LAPSED_ACCOUNT_SWEEP_MAX_DELETES` is the optional brake against that — a run stops after erasing that many accounts and logs that it was capped (unset = unbounded, the default; `0` stops startup; `purge-lapsed-accounts -max-deletes=0` lifts a configured cap for one run). A run also stops early after five delete failures in a row, so a persistent storage fault does not walk every candidate; the candidates stay eligible for the next run. `LAPSED_ACCOUNT_SWEEP_INTERVAL=0` turns the in-process sweep off entirely — which is also the rollback lever, effective on restart with no new image.

The same work is available on demand as a subcommand, for a one-off run, a dry-run audit, or as the sole trigger on a deployment that keeps the interval at `0`:

```bash
ovumcy-sync-community purge-lapsed-accounts            # deletes eligible accounts
ovumcy-sync-community purge-lapsed-accounts -dry-run    # report only, deletes nothing
ovumcy-sync-community purge-lapsed-accounts -limit 200  # list candidates 200 at a time; the run still drains all
ovumcy-sync-community purge-lapsed-accounts -max-deletes 50  # stop after erasing 50 (overrides LAPSED_ACCOUNT_SWEEP_MAX_DELETES; 0 = unbounded)
```

The subcommand never migrates: against a database whose schema is not at its build's version it exits with an error and changes nothing. Run `migrate` with the same build first.

Both triggers drive the identical eligibility path and are idempotent, so an existing cron or systemd timer alongside the in-process sweep is harmless — neither can delete anything the other would have spared. Each subcommand run prints a stable, greppable summary to stdout and never logs anything beyond account ids:

```
lapsed_account_sweep_dry_run=false
lapsed_account_sweep_examined=3
lapsed_account_sweep_deleted=1
lapsed_account_sweep_deleted_account_id=<account id>
```

A run stopped by `-max-deletes` (or the env cap) adds `lapsed_account_sweep_capped=true`; the accounts left behind stay eligible and the next run continues with them.

Operational notes:

- **A resubscribe within the grace period is always safe.** The managed service sends the reactivation signal, then mints; the reactivation clears the lapse marker, the mint restores `premium_active`, and the device's encrypted snapshot is never touched.
- **The signal is idempotent.** Replaying `{"active": false}` for an already-lapsed account never pushes the recorded lapse timestamp forward, so a retried or duplicated signal can never extend the retention window past the configured grace period.
- **The sweep re-checks eligibility at the moment of deletion, not at the moment of listing.** If a resubscribe races a scheduled sweep run, the account and every row it owns survive intact — the delete is scoped inside one transaction that re-verifies the account is still lapsed and still past grace before anything is removed.
- **This erases the whole account**, the same as `DELETE /account` or the managed-bridge purge: sessions, devices, the encrypted blob, the recovery-key package, the signed device registry with its sealed keys and backup headers, and the account row itself, in one transaction (a stamped revoke stays as one id + time row, `managed_revoke_tombstones`). The device re-uploads its snapshot on the next sync after resubscribing past the grace period.
- Deploy `ovumcy-sync-community` before the managed service starts calling this endpoint — it is purely additive and safe to have present-but-unused on an older managed deployment.
