# Troubleshooting

Symptom, cause, fix. Every error key below is the literal `error` value the server returns. For
setup see [self-hosting.md](self-hosting.md); for upgrades see [upgrading.md](upgrading.md).

First checks, in order:

1. `docker compose ps` — is the container `healthy`?
2. `docker compose logs --tail=100 ovumcy-sync-community` — startup refusals (bad config, schema
   ahead of the binary, unwritable `/data`) are logged there, and `serve` exits before listening.
3. `GET /healthz` answers `200` whenever the HTTP loop is alive. `GET /readyz` also touches the
   database and answers `503 not_ready` when the store is unusable or its schema is not the one
   this binary expects.

## The app cannot reach a server that answers over http

**Cause.** The Ovumcy app accepts only `https://` addresses with a certificate the phone trusts.
An `http://` address (a LAN IP and port included) or a self-signed certificate fails as a network
error, even though `curl` reaches the server.

**Fix.** Put a TLS reverse proxy in front with a publicly trusted certificate or one from a CA
installed on the phone, and enter the `https://` hostname in the app. See "TLS Is Required For
The Mobile App" in [self-hosting.md](self-hosting.md).

## Everyone gets `429 rate_limited` behind a reverse proxy

**Cause.** `TRUSTED_PROXY_CIDRS` is unset (or does not contain the proxy's address), so the server
keys the auth rate limiter on the TCP peer, which is the proxy. All users then share one bucket per
route (`AUTH_RATE_LIMIT_COUNT` per `AUTH_RATE_LIMIT_WINDOW`, default 5 per 15 minutes).

**Fix.**

1. Set `TRUSTED_PROXY_CIDRS` to the proxy's own address as the app container sees it
   (comma-separated if there are several proxies). Pin the proxy to a fixed address on its Docker
   network and list that address, not the subnet: any other container on a trusted subnet could
   choose its own rate-limit key.
2. Make the proxy send `X-Forwarded-For` carrying the real client address. The server walks that
   header from the right and uses the first address that is not itself a trusted proxy.
   `X-Real-IP` is never read. If the connecting peer is not trusted, the header is ignored.
3. Have the proxy overwrite client-supplied values rather than append to them. Working examples:
   [nginx](examples/reverse-proxy/nginx/setup.md), [Traefik](examples/reverse-proxy/traefik/setup.md).

Do not trust a whole public range just to silence the 429: any client could then pick its own
rate-limit key.

## Container is `unhealthy`

**Cause.** The image `HEALTHCHECK` runs `ovumcy-sync-community healthcheck`, which requests
`/readyz` on the address in `BIND_ADDR` (loopback when its host is empty, `0.0.0.0` or `::`;
default port `8080`) with a 5 s timeout.
`/readyz` is schema-aware, so unhealthy means the process cannot serve the database it holds:
the file is unreadable or unwritable, the schema is ahead of this binary, or migrations are
pending.

**Fix.** Read the logs: the entry `not ready` has the cause in `reason`, and is repeated every 5
minutes while it lasts. Then, as applicable: fix `/data` permissions (next section), run
`migrate` for pending migrations, or deploy the build that applied the schema (see
"schema is ahead" below). If you changed `BIND_ADDR` to another address or port, the check follows it.

## `permission denied` on `/data`

**Cause.** The image runs as uid/gid `65532` (distroless nonroot) and `/data` is the volume
holding the SQLite file. A bind mount or a volume created by another user is not writable by it.

**Fix.** Make the directory owned by `65532:65532` (`chown -R 65532:65532 <host-path>`), or use a
named Docker volume, which is seeded from the image with that owner. Do not run the container as
root to work around it.

## `503 totp_not_configured`

**Cause.** `FIELD_ENCRYPTION_KEY` is unset (or empty). Two-factor is off by default and the
`/auth/totp/*` endpoints all return this.

**Fix.** To use 2FA, set `FIELD_ENCRYPTION_KEY` to a hex-encoded key of at least 32 bytes (64 hex
characters) and restart; see "Optional Two-Factor Authentication" in
[self-hosting.md](self-hosting.md). If nobody uses 2FA, the response is expected; set the key all the
same, because the server's own sign-in keys are stored unencrypted without it.

## Startup fails: `FIELD_ENCRYPTION_KEY must not be all zero bytes`

**Cause.** The key decodes to all zero bytes, typically a placeholder such as 64 `0` characters.
It would encrypt TOTP secrets under a key anyone can guess, so every command refuses it.

**Fix.** Generate a key with `openssl rand -hex 32`, set it, and restart. TOTP secrets enrolled
under the zero key cannot be decrypted with the new one, so those owners sign in with a recovery
code (`POST /auth/forgot-password`, which clears their TOTP) and re-enroll. A server that needs no
2FA should have a key too: without one its sign-in keys are stored unencrypted.

## Startup fails: `sign_in_keys_locked`

**Cause.** The database holds the server's own sign-in keys, encrypted under a
`FIELD_ENCRYPTION_KEY` that is neither the present value nor in `FIELD_ENCRYPTION_KEY_PREVIOUS`. The
variable was removed or changed, or the database is a backup from the time of another key. The start
changed nothing.

**Fix.** Set the value the server used before. After a planned change of the key, list the old value in
`FIELD_ENCRYPTION_KEY_PREVIOUS` and start once; the start encrypts the keys under the new one.

If you are sure that the value is the right one, the stored keys may be damaged, or somebody changed
their order in the database: restore the database from a backup, and find out who can write to the file.
An image built from `main` in December 2026, which was no release, stored the keys in another form that
later images do not open. On such a test server make new keys as below.

Only if the value is lost: stop the server, set a new key (`openssl rand -hex 32`) and make new sign-in
keys. Without `-confirm` the command changes nothing and counts the key sets that open and those that
do not. `-delete-lost` allows it to delete the latter; without it the command refuses.

```bash
docker compose run --rm ovumcy-sync-community replace-sign-in-keys
docker compose run --rm ovumcy-sync-community replace-sign-in-keys -confirm -delete-lost
```

This cannot be undone without a backup of the database. Key sets that still open stay in use. Under a
deleted one, every account that signs in with OPAQUE has to reset its password with the recovery code;
its synced data stays. No released app signs in with OPAQUE yet. A server that was not stopped goes on
with the old keys until it restarts: accounts under a deleted set still sign in there, and a new
registration, a password change or a reset with OPAQUE may fail with a 500. 2FA
secrets under the lost key stay unreadable either way: see "An account with 2FA fails to log in after
a key change".

A password reset that is held at that time (`PASSWORD_RESET_TOTP_DELAY`) is affected too. It still takes
effect when it is due, but the new password chosen with OPAQUE opens nothing. From then on the person
needs the recovery code that was shown at that reset; the earlier one no longer works.

## Startup fails: `sign_in_keys_damaged`

**Cause.** A stored set of sign-in keys was read, but it is not a valid one, an unencrypted set stands
beside an encrypted one, or the sets are not in the order of their places. The server never writes the
last two: the database file is damaged or somebody changed it. If it was not you, find out who can write
to the file.

**Fix.** Restore the database from a backup. If there is none, make new keys as described above. When
that command says that a key set is stored at the last possible place, only a backup helps.

## Startup fails: `sign_in_keys_missing`

**Cause.** Accounts sign in with OPAQUE, but the database holds no sign-in keys at all. The server never
deletes its last keys, so the file is damaged, was put together from parts, or somebody changed it. If it
was not you, find out who can write to the file. The start changed nothing: with new keys made silently,
nobody could sign in with their password, and nothing would say why.

**Fix.** Restore the database from a backup. If there is none, stop the server and make new keys on
purpose:

```bash
docker compose run --rm ovumcy-sync-community replace-sign-in-keys -confirm
```

Every account that signs in with OPAQUE then has to reset its password with the recovery code; its synced
data stays. For a reset that is held at that time, see `sign_in_keys_locked` above.

## Every start warns: "accounts or held password resets need a set of the server's sign-in keys"

**Cause.** The database no longer holds the key set that these accounts sign in with. After
`replace-sign-in-keys -delete-lost` that is expected, and the number falls as people reset their
password. If you did not run that command, the file was changed by somebody else or put together from
parts.

**Fix.** After the command: tell the people concerned to reset their password with the recovery code.
Otherwise restore the database from a backup and find out who can write to the file. The server does not
notice a removed key set that no account needs.

## An account with 2FA fails to log in after a key change

**Cause.** Login for an account that has enrolled in 2FA returns `503 totp_not_configured`
instead of a password-only session when the server has no key (fail closed). With a different
key set, the stored TOTP secret cannot be decrypted, so that account's second factor cannot be
verified.

**Fix.** Restore the original `FIELD_ENCRYPTION_KEY` from the separate secret store it is kept in
(never from the database backup, which must not hold it). To replace the key on purpose, keep the
old value in `FIELD_ENCRYPTION_KEY_PREVIOUS` while stored secrets are re-encrypted; without it the
change forces every 2FA-enabled owner to re-enroll. See the rotation steps in
[self-hosting.md](self-hosting.md).

## Uploads time out or fail on slow links

**Cause.** `PUT /sync/blob` carries the ciphertext base64-encoded in JSON. With the default
`MAX_BLOB_BYTES` of 16 MiB the server accepts a request body of about 21.3 MiB (4/3 of the blob
size plus 8 KiB). The server enforces `HTTP_READ_TIMEOUT` (default `10s`) and
`HTTP_WRITE_TIMEOUT` (default `15s`); a slow link may not finish the body in time. A proxy in
front has its own limits too.

**Fix.**

- Raise `HTTP_READ_TIMEOUT` and `HTTP_WRITE_TIMEOUT` (Go durations, must be positive).
- Make the proxy body-size limit larger than the encoded request (the examples use 32 MiB) and
  its read/send timeouts at least as long as the app's, or the proxy cuts the request first
  (nginx `413`, `408`, `504`).
- A body over the app's limit is rejected as `413 payload_too_large`; a malformed body inside
  the limit stays `400 invalid_json`.

## `schema is ahead of this binary`

**Cause.** An older image was started against a database a newer build already migrated.
Migrations only move forward; `serve` and `migrate` both refuse, naming the migration, and a
running older process turns `503 not_ready` on `/readyz`.

**Fix.** Deploy the build that applied the migration, or restore the database backup taken
before the upgrade together with the older image. See "Upgrading And Rolling Back" in
[self-hosting.md](self-hosting.md) and [upgrading.md](upgrading.md).

v0.3.0 and earlier never show this error: started on a migrated database they serve on it. If
you rolled back to v0.3.0 without restoring the pre-upgrade backup, stop it and restore that
backup, or move forward to the newer image again.

## Browser or web client rejected: `403 origin_not_allowed`

**Cause.** Any request (preflight or not) with an `Origin` header that is not in
`ALLOWED_ORIGINS` is refused. Without `ALLOWED_ORIGINS` no origin is allowed — including a web
client served from the server's own origin, since browsers send `Origin` on same-origin `POST`,
`PUT` and `DELETE` too. A request without `Origin` is refused too when the browser marks it
`Sec-Fetch-Site: cross-site` or `same-site` — a link or tag on another site pointing at an API
route; `/healthz`, `/readyz` and `/metrics` are exempt. Native apps send neither header and are
not affected.

**Fix.** A request without `Origin` refused by its `Sec-Fetch-Site` is a navigation or tag from
another site, not an API client: `ALLOWED_ORIGINS` does not apply to it; call the API with
`fetch` from an allowed origin instead. For a refused `Origin`, add the exact origin (scheme, host, port, no trailing slash) to the comma-separated
`ALLOWED_ORIGINS` and restart. Allowed origins get `Access-Control-Allow-Headers:
Authorization, Content-Type, Ovumcy-Proof` and methods `GET, POST, PUT, DELETE, OPTIONS`. If the proxy
answers `OPTIONS` itself, make sure it does not strip these headers.

## Every request rejected: `403 host_not_allowed`

`ALLOWED_HOSTS` is set and the request's `Host` is not in it. Add the name clients use to reach the
server (port and case do not matter). Behind a reverse proxy that rewrites `Host` (nginx's
`proxy_set_header Host $proxy_host`, for one), pass the original `Host` through (`$host`) or list
the name the proxy sends. A request to an IP address or to `localhost` always passes.

## Sign-in refused: `403 server_name_not_allowed`

`ALLOWED_HOSTS` is set, and the server address in the app is not in it. Add that name or address (without
the scheme; an IPv6 address may stand in brackets) and restart. For the sign-in an IP address and
`localhost` have to be listed too. Behind a proxy the name in the app counts, not the one the proxy sends.

## `/metrics` returns `404 not_found`, `401 unauthorized` or `403`

- `404 not_found` — `METRICS_ENABLED` is not `true`; the endpoint is off by default.
- `401 unauthorized` — the scraper did not send `METRICS_BEARER_TOKEN` as a matching
  `Authorization: Bearer <token>`.
- `403` with body `metrics_not_exposed` — the reference proxy configs block `/metrics` at the
  public edge on purpose. Scrape it from inside the Docker network instead of through the proxy.
