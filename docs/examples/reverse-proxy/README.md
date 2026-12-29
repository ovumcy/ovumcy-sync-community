# Reverse proxy examples

Reference edges for `ovumcy-sync-community`: [Caddy](../../../deploy/caddy/Caddyfile) (used by
`docker-compose.caddy.yml`), [nginx](nginx/setup.md) and [Traefik](traefik/setup.md). Each
terminates TLS, forwards the real client address, and blocks `/metrics` and `/managed/*` publicly.
They are baselines; adapt them to your TLS policy.

## Access logs

An access log records the address and time of every call, so it shows when a person used the app.
The server keeps no such log, and the examples do not add one:

- **nginx** logs every request unless told otherwise; the example sets `access_log off` in both
  `server` blocks, and `error_log … error` because the stock `notice` level also writes a line with
  the client address for every upload buffered to disk.
- **Caddy** writes access logs only for a site with a `log` directive, and the
  [Caddyfile](../../../deploy/caddy/Caddyfile) has none. Do not add one.
- **Traefik** keeps `accesslog` at `false` by default, and the example does not set it. Do not add
  `--accesslog` or an `accessLog` section.

An error log remains. When a call fails at the proxy, for example while the server restarts, nginx
and Caddy write one entry with the client address and the path; Caddy shows the `Authorization`
header as `REDACTED`. A path can contain a device id (`/sync/devices/{device_id}`). To leave these
entries out in Caddy, put this block at the top of the Caddyfile; failed calls are then not logged
at all:

```
{
	log default {
		exclude http.log.error
	}
}
```

If you switch an access log on to look into a problem, switch it off again afterwards and delete
what it wrote. How long to keep logs: [logging.md](../../security/logging.md#how-long-logs-live).

## Revocation, cipher policy and Encrypted Client Hello

- **nginx** staples OCSP (`ssl_stapling on`, `ssl_stapling_verify on`, with a `resolver` and the CA
  chain in `ssl_trusted_certificate`) and sets an explicit TLS 1.2 `ssl_ciphers` list (ECDHE with
  AEAD only); TLS 1.3 suites are not configurable there. ECH needs a build of nginx linked against
  an ECH-capable TLS library; stock releases do not offer it, so the server name stays visible in
  the handshake.
- **Caddy** staples OCSP by default and uses a modern cipher selection without configuration. ECH
  support is recent and needs a Caddy version that documents it, plus an HTTPS DNS record; check
  the Caddy release notes before relying on it.
- **Traefik** takes its TLS policy from a `tls.options` entry (`minVersion`, `cipherSuites`) that
  the example does not set, so add one to pin it; check its documentation for OCSP stapling of
  your certificate source. ECH is not offered in the versions this example targets; the server
  name stays visible.

Stapling only works when the certificate names an OCSP responder. Let's Encrypt stopped issuing
OCSP URLs in 2025, so with its certificates stapling is a no-op (nginx logs a warning at startup);
revocation then relies on short certificate lifetimes and CRLs.

With none of these is the server name hidden from a network observer unless ECH is actually
enabled end to end (proxy, DNS record, and a client that supports it). The mobile app does not
depend on it.
