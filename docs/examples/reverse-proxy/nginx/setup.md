# nginx reverse proxy

A reference edge for `ovumcy-sync-community`: TLS termination, the real client address forwarded
for rate limiting, a request size and timeout budget that fits blob uploads, and `/metrics` and
`/managed/*` blocked publicly. [nginx.conf](nginx.conf) is a `conf.d` file; adapt `server_name` and
the certificate paths. The certificate must be one the phone trusts — publicly trusted, or issued
by a CA installed on the device; the Ovumcy app refuses a self-signed one
([self-hosting.md](../../../self-hosting.md), "TLS Is Required For The Mobile App").

OCSP stapling reads the CA chain (without the leaf) from `certs/chain.pem`; see
[the proxy examples overview](../README.md) for cipher policy and ECH.

## What it does and why

- **TLS** terminates at nginx; the app container speaks plain HTTP on `:8080`.
- **Client address.** `X-Forwarded-For` and `X-Real-IP` are set to `$remote_addr`, replacing
  anything the client sent; the server reads only `X-Forwarded-For`, and only from addresses in
  `TRUSTED_PROXY_CIDRS`; see [troubleshooting.md](../../../troubleshooting.md).
- **Body size.** `client_max_body_size 32m`. With the default `MAX_BLOB_BYTES` (16 MiB) a blob upload
  is a base64 JSON body of about 21.3 MiB. Raise the limit together with `MAX_BLOB_BYTES`.
- **Timeouts.** 30 s, above the app defaults `HTTP_READ_TIMEOUT=10s` and `HTTP_WRITE_TIMEOUT=15s`.
  If you raise the app values, raise these too.
- **Logs.** Both `server` blocks set `access_log off` and `error_log … error`. nginx's stock
  configuration logs every request with its address and time, and at its `notice` level also warns
  about every upload it buffers to disk, address included. See
  [the overview](../README.md#access-logs).
- **`/metrics`** returns `403` at the edge. Scrape it from inside the Docker network.
- **`/managed/*`** returns `403` at the edge. The managed bridge's one caller reaches the app over
  the private network, never through the public edge.

## App settings that must match

```
TRUSTED_PROXY_CIDRS=<nginx's own address as the app sees it, e.g. 172.30.0.2/32>
```

With nginx in a container, pin it to a fixed address on its Docker network (`ipv4_address`) and
list only that address; `docker network inspect <network>` shows it. With nginx on the host, the
app sees the gateway of the network its container is attached to as the peer, and lists that one
address. A compose project gets its own network, so this is usually not the default bridge's
`172.17.0.1`: read the gateway with `docker network inspect <network> --format
'{{(index .IPAM.Config 0).Gateway}}'`. Trusting the whole subnet lets any other container on
that network choose its own rate-limit key, and a public range is never right.
Without it every user shares one rate-limit bucket and gets `429 rate_limited`.

## Run

Put nginx and the app on one Docker network and mount the config and certificates, for example:

```yaml
services:
  nginx:
    image: nginx:<version>@sha256:<digest>
    ports: ["80:80", "443:443"]
    volumes:
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
      - ./certs:/etc/nginx/certs:ro
    depends_on: [ovumcy-sync-community]
```

Pin the image as `tag@sha256:digest`, like the Caddy and Traefik overrides: a floating tag such as
`nginx:stable` changes under you on the next pull. Resolve the current stable release to a tag and a
digest with `docker buildx imagetools inspect nginx:stable`, put both in the file, and move them
together when you upgrade.

Validate before reloading:

```bash
docker run --rm \
  -v "$PWD/nginx.conf:/etc/nginx/conf.d/default.conf:ro" \
  --add-host ovumcy-sync-community:127.0.0.1 \
  nginx:<version>@sha256:<digest> nginx -t
```

(That check also needs the certificate files at the configured paths.)
