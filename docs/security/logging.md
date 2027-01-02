# Logging

The server logs to stderr as JSON, one object per line, through `log/slog`; the process default
logger is set at startup, so the standard library `log` calls are written in the same shape (the text
is the `msg` field). Each entry's `time` is RFC 3339 in UTC with an explicit zone (`Z`), and a
JSON encoder escapes line breaks, so no value can split an entry. There are no request or access
logs; the security events below are the only per-request entries. Related:
[threat-model.md](threat-model.md), [data-handling.md](data-handling.md).

## Levels

| Level | Meaning |
| --- | --- |
| `ERROR` | Something failed: a start or command that ended with an error, `not ready`, a sweep that failed, a database close or checkpoint that failed, a changed certificate that cannot be loaded, a 500, a panic. Alert on it |
| `WARN` | It works, but look at it: a weak or missing key, accounts whose sign-in keys the database no longer holds, an exposed secret file, an account a sweep skipped, a sweep stopped at its cap, requests not drained at shutdown, a blocked checkpoint, a sweep or a write cut short by the shutdown or by a client that hung up; also refused requests and what `net/http` reports about a connection (a failed TLS handshake), which any client can cause |
| `INFO` | Notices and successes |

## Security events

Every authentication outcome and every refused gate writes one entry with `msg` `security_event`
(`internal/api/auditlog.go`), after the response is complete. Fields:

| Field | Content |
| --- | --- |
| `event` | The event type (below) |
| `route` | The registered route pattern, for example `POST /auth/login` (`unrouted` when no route matched); never the request path, which can hold ids |
| `result` | `success`, `failure`, `refused`, `rate_limited`, `error`, `totp_challenge_issued` for a password check that stops at a second factor, or `reset_pending` for a recovery-code reset of a TOTP account held for `PASSWORD_RESET_TOTP_DELAY` |
| `status` | The HTTP status |
| `error_code` | The stable error key the response carried, when it was an error |
| `account_id` | The random account id, when the request resolved one (login, challenge, register, password-reset-request and password-reset successes (a held one included), a password reset refused on its TOTP code, a refused TOTP challenge whose challenge was issued to an account (an unknown challenge id names none), a client logout, every authenticated route, and every managed-bridge route once its account id passes the bridge's own format check, lowercased as stored) |
| `client_ip` | Only with `LOG_CLIENT_IP=true`: the address the rate limiter keys on (the socket peer, or the forwarded client behind `TRUSTED_PROXY_CIDRS`; an IPv6 client as its /64) |
| `limiter_class` | On a 429 only: `auth`, `sync`, `session_read`, `session_issue` or `totp_budget`; the class of the limiter, never its key |
| `error_class` | On a 500 only: the Go type of the innermost error (or `panic:<type>`), never its text |
| `pending_reset` | `applied` when a sign-in or forgot-password applied the account's held reset (TOTP removed, every session revoked), whatever that request's own result; `account_id` then names the account |
| `session_state` | Only on a client logout that ended a session already past `SESSION_TTL` (`expired`) or `SESSION_IDLE_TTL` (`idle`): the token signed nobody in at that moment. Absent for a live session |
| `operation` | On `POST /sync/state`: `append`, `package_replacement`, `phrase_change` or `start_over`. Absent when the request named no known operation or was refused before its body was read. On a `sign_in_start` with a session that was answered: the `purpose`, for example `change-password` or `delete-account`. On a `register_start` with a good reset token: `reset`; `account_id` then names the account |
| `reason` | Only on `sessions_ended`: `device_dropped` (a new device took the place of the one unused for longest), `device_removed` (`DELETE /sync/devices/{device_id}`) or `session_cap` (a sign-in past `MAX_SESSIONS_PER_ACCOUNT`) |
| `sessions` | Only on `sessions_ended`: how many sessions ended. The device and the sessions are never named; this entry has no `status` |

Events: `register`, `login`, `register_start` and `sign_in_start` (the first request of a
registration and of a sign-in with OPAQUE), `totp_challenge`, `totp_enroll_start`, `totp_enable`, `totp_disable`,
`password_change`, `password_reset_request`, `password_reset`, `password_reset_cancel` (the owner
cancelling a held reset), `recovery_code_regenerate`, `account_delete`, `session_revoke` (client
logout and the bridge revoke), `managed_session`, `managed_account_purge`, `managed_recovery_key`,
`managed_premium`, `managed_state_permission` (the bridge permits one phrase change or start-over;
the token is never logged), `state_write` (each of these on success, failure and error); `sessions_ended` (one
for each device row or group of sessions a request ended without naming it, beside the request's own
entry); and, on any route,
`step_up_failure` (a wrong current password or TOTP code on a step-up route), `bearer_invalid` (a
401 the session check wrote: an unknown, expired or revoked bearer), `bridge_token_invalid`,
`metrics_token_invalid`, `rate_limited`, `host_not_allowed`, `origin_not_allowed`, `unauthorized`
(a 401 no token check wrote, on a route not listed above: the account or session went away between
authentication and the work), `input_refused` (input the server would not accept, with `error_code`
naming why: a 400 or 413 on a route not listed above, and a 415 on any path, which is refused before
the route runs) and `internal_error` (a 500 on a route not listed above). A 400 or 413 on a listed
route is that route's own failure. A token event
comes from the check that refused, never from the status alone, so a wrong password, an invalid
reset token or a wrong TOTP code is its route's own failure. A TOTP code is a step-up only where it
confirms a sensitive change (disable, account delete, device removal); a wrong or replayed code at
sign-in is a `totp_challenge` failure, one completing enrollment a `totp_enable` failure and one on
a password reset a `password_reset` failure, `error_code` naming which. Successes log at INFO,
refusals and failures at WARN, 500s at ERROR. The route table is `auditRouteEvents`; a test checks every key against the
registered routes.

With OPAQUE the app learns first that a password was wrong and sends no second request. A wrong
password is then a `sign_in_start` that no `login` follows, and it names no account, because the
server cannot tell. Many of them in a short time are what `login` failures are for a password.

An action that asks a signed-in account for its password again begins with a `sign_in_start` too. That
entry has the `account_id` and the `operation`. A wrong password there leaves no `step_up_failure`, only
a `sign_in_start` that the action does not follow; several of them for one account are what several
`step_up_failure` entries are for a password.

The `Ovumcy-Proof` header and the messages in the bodies are never logged.

The login string is never logged, with or without `LOG_CLIENT_IP`. The client address is off by
default: it is personal data, and the account id and limiter class already say who and what. Turn it
on when you need to tie a burst of failures to a source; the address is the limiter's bucket key, so
it is the same value a lockout was charged to.

A recovered handler panic is its own entry (`recovered_panic`) and also shows as an `internal_error`
or route event with `error_class` `panic:<type>`.

### Destination, time and access

- The destination is stderr; the process does not write files or ship logs. Your container runtime or
  service manager owns the stream.
- Timestamps are the server's clock in UTC. Keep the host clock synchronized (NTP or the platform's
  time service): without it, entries cannot be ordered against a reverse proxy's log or another host's.
- These entries show who tried what and when, by account id and route. Restrict read access to the
  log stream to the operator, and apply the retention below.

## What is logged

| Event | Content | Source |
| --- | --- | --- |
| Startup | Database path, "applied database migrations", the number of managed accounts' sessions `serve` ended, listen address | `main.go` |
| Exposed secret file | A `WARNING` naming the `*_FILE` or `TLS_KEY_FILE` variable whose file every user can access; never the path or the content | `main.go` |
| Weak field key | A `WARNING` naming `FIELD_ENCRYPTION_KEY` or `FIELD_ENCRYPTION_KEY_PREVIOUS` with the rotation steps; never the key | `field_key_strength.go` |
| Unencrypted sign-in keys | A `WARNING` naming `FIELD_ENCRYPTION_KEY` on every start without it, and a notice at the start that encrypts them; never a key | `sign_in_keys.go` |
| Missing sign-in keys | A `WARNING` on every start with the number of accounts and held password resets whose key set the database no longer holds; never an account or a key set | `sign_in_keys.go` |
| Database close failure | The close error | `main.go` |
| Fatal startup error | The configuration or startup error | `main.go` |
| Not ready | `not ready` with the `reason` why `/readyz` answers 503: the text of the schema check or of the database driver, or the type of a panic. Written when the reason appears or changes, then every 5 minutes at most while it is probed; `ready again` after it | `Store.CheckReady`, `internal/db/sqlite.go` |
| Lapsed-account sweep | Counts examined and deleted; one `account_id=<id>` line per deleted account; the sweep error, if any; a notice when the in-process sweep is disabled | `main.go` |
| Inactive-account sweep | Counts examined and deleted; one `account_id=<id>` line per deleted account; one WARN entry with `account_id` per account it could not erase and skipped until the next run; the sweep error, if any; a notice when it restarted every account's count or is off | `main.go` |
| Expired-rows sweep | Counts of deleted sessions, password reset tokens, TOTP challenges, managed revoke tombstones and used sign-in tickets; the sweep error, if any; a notice when disabled | `main.go` |
| Shutdown | A notice when in-flight requests were not drained in time, with the error | `main.go` |
| WAL checkpoint after account erase | The error's type, or a notice that a concurrent connection blocked the checkpoint | `Store.CheckpointAfterErase`, `internal/db/repositories.go` |
| Session touch failure | The error's type, never its text | `internal/services/auth_service.go` |
| Security event | See [Security events](#security-events) | `logSecurityEvent`, `internal/api/auditlog.go` |
| Background sweep pass that panicked | The sweep name, the panic's type, the stack; the loop runs its next pass | `recoverSweepPanic`, `main.go` |
| Recovered handler panic | Method, route pattern (never the path), panic type and length, stack trace (a field of one JSON entry) | `serveWithPanicRecovery`, `internal/api/server.go` |

Account ids are random identifiers, not logins. Sweep entries report counts and ids, never row
contents.

## Request-value sanitizer

The only request-derived value that reaches a log call is the HTTP method in the panic entry (the
entry names the route pattern, never the URL path), and it passes through `sanitizeLogValue` (`internal/api/server.go`). It removes:

- C0 control characters below 0x20, which includes CR and LF, and DEL (0x7F);
- the C1 range 0x80-0x9F, because a percent-decoded path can carry U+009B, a single-character CSI
  that a UTF-8 terminal executes like an escape sequence;
- the Unicode format category (Cf), which includes bidirectional overrides that reorder how a line
  is displayed;
- the line and paragraph separators U+2028/U+2029 (Zl, Zp), which JSON and JavaScript log viewers
  break lines on like LF.

This closes log forging by line breaks (CWE-117) and terminal-escape injection. Printable runes,
including non-ASCII text, are kept. The query string is not logged.

## Panic-recovery shape

A handler panic is converted to a 500 `internal_error` response when the response has not started
(`recoveryWriter`), and one entry is logged:

```
{"time":"...Z","level":"ERROR","msg":"recovered_panic","method":"<METHOD>","route":"<route pattern>","panic_type":"<Go type>","panic_len":<n>,"stack":"<stack trace>"}
```

The panic value itself is never rendered, only its dynamic type and the length of its rendering,
because a panic value can carry request-derived text such as a login or header content. The stack
trace comes from the binary's symbol table and carries no request text. The body, headers and query
are never included.

## What is never logged

- passwords, recovery codes, password reset tokens;
- session bearer tokens and the `Authorization` header, including the managed-bridge and metrics
  tokens;
- login identifiers (the login is never passed to a log call);
- TOTP secrets, TOTP codes and challenge ids;
- `FIELD_ENCRYPTION_KEY`, `FIELD_ENCRYPTION_KEY_PREVIOUS`, `MANAGED_BRIDGE_TOKEN`, `METRICS_BEARER_TOKEN`;
- the server's sign-in keys: a start that cannot open them names the random id of the key set only;
- blob contents or recovery-key package fields;
- client IP addresses, unless `LOG_CLIENT_IP=true` adds one to a security event; user agents,
  request bodies and query strings, always;
- rate-limit keys (they embed addresses and logins): a 429 logs the limiter's class only;
- error text on a 500: only the error's Go type.

Error text is logged only for sweeps, the readiness check, the database close and a failed start or
command. No request reaches these paths; the errors wrap store and driver errors, which
carry SQL or driver text but not request fields. Treat that as a property to re-check when adding a
log call, not as a guarantee about third-party error text.

## Operator guidance

- Logs contain account ids, paths and counts. They are low sensitivity but still metadata: a deleted
  account id remains in historical logs.
- Keep the reverse proxy's access log off, as the
  [proxy examples](../examples/reverse-proxy/README.md#access-logs) do: it records the address and
  time of every call. Apply the retention below to the proxy's error log, and keep `Authorization`
  headers and request bodies out of its logs.
- If a log excerpt is shared for a bug report, remove account ids first.

### How long logs live

Keep logs for a short fixed time, for example 7 to 30 days; the application writes nothing that must
be kept for audit. The process does not rotate or delete its own output, so the container runtime or
service manager decides, and its default is often "forever":

- Docker's `json-file` driver does not rotate by default. The log grows until the container is
  removed, which `docker compose down` or an upgrade does. `max-size` and `max-file` (the `logging:`
  options of a compose service) limit the size, not the age: on a quiet server 10 MB can hold years.
- For a limit by age use a store that has one, for example the `journald` driver with
  `MaxRetentionSec=30day` in `journald.conf`.
- A copy counts too: a log shipped elsewhere, a host backup or a snapshot keeps its entries until it
  is deleted itself.

Coarse or missing times in the database protect less when a log beside it holds exact ones.
