# Reverse proxy examples

Reference edges for `ovumcy-sync-community`: [Caddy](../../../deploy/caddy/Caddyfile) (used by
`docker-compose.caddy.yml`), [nginx](nginx/setup.md) and [Traefik](traefik/setup.md). Each
terminates TLS, forwards the real client address, and blocks `/metrics` and `/managed/*` publicly.
They are baselines; adapt them to your TLS policy.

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
