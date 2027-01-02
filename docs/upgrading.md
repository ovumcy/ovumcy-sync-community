# Upgrading

The ordinary path is: name the new image, pull it, run `migrate`, start `serve`. Rolling back is not
symmetric — read "Rollback limits" before you start. Background:
[self-hosting.md](self-hosting.md) ("Upgrading And Rolling Back").

## Which image your server runs

`docker-compose.yml` alone builds the server from the checkout it stands in. With it,
`docker compose pull` fetches no server, and `docker compose up -d` goes on with the build made
before. `docker compose ps` shows what runs, under `IMAGE`:

- **A published image** (`ghcr.io/ovumcy/ovumcy-sync-community@sha256:…`): an upgrade changes its
  name. This is the way the steps below are written for.
- **Your own build** (`…-ovumcy-sync-community`, without a digest): see "If you build from the
  source" below, or change to the published image. The data stays where it is.

To run a published image, take `docker-compose.release.yml` from this repository, put it beside
`docker-compose.yml`, and set both in the `.env` file next to them (Docker Compose 2.24.4 or newer):

```
COMPOSE_FILE=docker-compose.yml:docker-compose.release.yml
SYNC_IMAGE=ghcr.io/ovumcy/ovumcy-sync-community@sha256:<digest>
```

- `COMPOSE_FILE` replaces the list of files Compose would find by itself. Add every other file you
  use, after these two: `docker-compose.override.yml`, `docker-compose.caddy.yml`. On Windows the
  separator is `;`.
- `-f` options on the command line replace `COMPOSE_FILE`. If you type them, add
  `-f docker-compose.release.yml` after `-f docker-compose.yml` in every command.
- Without `SYNC_IMAGE` every command stops and names the variable.

## Compatibility

- **Ovumcy app:** the public Ovumcy app needs the first release after v0.3.0 or newer. Against
  v0.3.0 its registration fails after the account is created, and its step-up requests (2FA code
  on password change and recovery-code regeneration, password on account and device removal) are
  refused or ignored.
- **ovumcy-managed:** v0.2.0 and later send `as_of` on the bridge lapse and reactivation signals,
  which v0.3.0 refuses and later releases require. Upgrade this server first, and deploy it by
  version or digest.
- **ovumcy-managed v0.3.0 or newer** is required from the first release after v0.4.3: the bridge
  refuses a session mint without `authorized_at` and a session revoke without `as_of`
  (`400 invalid_managed_instant`; the revoke still deletes the sessions). v0.3.0 sends both on
  every call.
- The release notes of each version open with its own `Compatibility` block
  ([CHANGELOG.md](../CHANGELOG.md)).

## Pre-upgrade checklist

1. **Plan the backup of the database.** It is made in step 3 of the procedure, with the server
   stopped and before `migrate`, not after: it is the only thing that makes a rollback possible.
   Other ways to make one, and the restore drill: [backup-restore.md](backup-restore.md).
2. **Confirm `FIELD_ENCRYPTION_KEY`** (if set) is kept in a separate secret store, never in the
   database backup. It cannot be recovered from the database; losing it, or running with a
   different key, leaves 2FA-enrolled accounts unable to log in until they re-enroll
   ([troubleshooting.md](troubleshooting.md)), and from migration 0023 on the server does not start
   at all: its own sign-in keys are encrypted under this key. A database and the key it was used with
   are one backup, kept in two places. To change the key on purpose, keep the old value in
   `FIELD_ENCRYPTION_KEY_PREVIOUS` (see the rotation steps in [self-hosting.md](self-hosting.md));
   do it as its own change, not within an upgrade.
3. **Read the release notes** for the target version for new or changed environment variables.
4. **Pin the image by digest.** Resolve the tag you intend to run to its `sha256:` digest and
   use `ghcr.io/ovumcy/ovumcy-sync-community@sha256:<digest>` as `SYNC_IMAGE`, so what you verified
   is what runs. `docker buildx imagetools inspect ghcr.io/ovumcy/ovumcy-sync-community:vX.Y.Z`
   prints the digest. Release tags are `X.Y.Z`, `vX.Y.Z`, `X.Y` and `latest`. From the
   first release after v0.3.0 on, `latest` and `X.Y` move only when a release is tagged; v0.3.0
   itself predates that rule and was published without `0.3.0` or `0.3` tags, and until the next
   release `latest` names an unreleased build of main. Use `vX.Y.Z` (or its digest), not
   `latest`. `main` is the unreleased tip of the main branch and may carry migrations no release
   has announced: do not run it in production.
5. **Verify the signature and provenance** of that image as described in "Verifying Release
   Integrity" in [self-hosting.md](self-hosting.md) (cosign v3 or newer; `gh attestation verify`
   for provenance and SBOMs). Do not copy the commands here; that section is the reference.
6. **Note the image that runs now**, the present value of `SYNC_IMAGE`: a rollback names it again. If
   your own build runs now, note the tag or commit it was built from, also when this upgrade moves
   you to the published image.

## Procedure

Run the commands in the directory of your compose files. CI runs them as they stand here, from the
last release to the new build and back.

1. Set `SYNC_IMAGE` in `.env` to the new image, then pull it. The old server still runs:

   <!-- steps: upgrade -->
   ```bash
   docker compose pull
   ```

2. Stop the server, so an old process does not hold the volume while the new one migrates:

   <!-- steps: upgrade -->
   ```bash
   docker compose stop ovumcy-sync-community
   ```

3. Back up the database. A clean stop leaves everything in the one file, so the copy is complete.
   After a stop that was cut short, or while another program holds the file open, the newest writes
   can still be in the `-wal` file beside it; the commands then make no copy and say so. Note the
   name they print:

   <!-- steps: upgrade backup -->
   ```bash
   backup=./backup/before-upgrade-$(date +%Y%m%d-%H%M%S).sqlite
   sudo mkdir -p ./backup
   if sudo test -s ./data/ovumcy-sync-community.sqlite-wal; then
     echo "NO BACKUP MADE: writes are still in the -wal file"
     false
   else
     sudo cp ./data/ovumcy-sync-community.sqlite "$backup" && echo "$backup"
   fi
   ```

   If no backup was made, do not go on. Close any other program that has the database open, start the
   old server once more with `docker compose start ovumcy-sync-community`, and repeat from step 2.
   Other ways to copy the database are in [backup-restore.md](backup-restore.md).

4. Run migrations once against the volume:

   <!-- steps: upgrade -->
   ```bash
   docker compose run --rm ovumcy-sync-community migrate
   ```

   `migrate` logs `applied database migrations` on success. If it refuses with
   `database schema is ahead of this binary`, you are starting an older image than the one that
   last touched the database. `migrate` has no time limit, since
   building an index over a large table can take minutes; stop it with Ctrl-C or SIGTERM, which
   rolls back only the migration in progress. Run one `migrate` at a time. A second run that
   waits more than 5 s for the first one's lock exits with `database is locked`, leaving no
   migration half-applied; run it again once the first has finished.
5. Start `serve`:

   <!-- steps: upgrade -->
   ```bash
   docker compose up -d
   ```

6. Check that the new image runs and is ready. `docker compose ps` must show the new digest under
   `IMAGE`, and `healthy` once the 20 s start period passes. `GET /readyz` must answer `200` (it
   also compares the applied migrations with what the binary embeds):

   ```bash
   curl -fsS https://<your-host>/readyz
   ```

   `GET /healthz` is a constant liveness answer and does not prove the database is usable.
7. Smoke-test from the Ovumcy app: sign in and run one sync.

### If you build from the source

There is no image to pull. In place of step 1, note the `IMAGE ID` of the running build, check out
the release and build it; the old server goes on running meanwhile:

```bash
docker compose images
git fetch --tags
git checkout vX.Y.Z
docker compose build
```

Then go on with step 2. Without `docker compose build`, `migrate` and `up -d` use the build made
before. Two builds have the same name, so in step 6 run `docker compose images` again: the
`IMAGE ID` must be another one.

## Rollback procedure

Read "Rollback limits" below first: this brings back the database of before the upgrade, and
everything written since is lost.

1. Set `SYNC_IMAGE` in `.env` to the image that ran before the upgrade, then pull it and stop the
   server. Keep the compose files of the newer version; an older image ignores settings it does not
   know. If your own build ran before the upgrade, take `docker-compose.release.yml` out of
   `COMPOSE_FILE` (or drop its `-f`) if you had added it, check out the old tag and run
   `docker compose build` in place of `docker compose pull`:

   <!-- steps: rollback -->
   ```bash
   docker compose pull
   docker compose stop ovumcy-sync-community
   ```

2. Put the backup back, under the name that step 3 of the upgrade printed. A `-wal` or `-shm` file of
   the replaced database must not stay beside it:

   <!-- steps: rollback -->
   ```bash
   sudo cp ./backup/before-upgrade-<time>.sqlite ./data/ovumcy-sync-community.sqlite &&
     sudo rm -f ./data/ovumcy-sync-community.sqlite-wal ./data/ovumcy-sync-community.sqlite-shm
   ```

3. Run `migrate` with the old image. It changes nothing on the right backup, and refuses with
   `database schema is ahead of this binary` on a database that the newer build has migrated (v0.3.0
   and earlier do not refuse):

   <!-- steps: rollback -->
   ```bash
   docker compose run --rm ovumcy-sync-community migrate
   ```

4. End the sessions that the backup brought back and drop its password resets: a session signed out or
   revoked since the backup would work again. This needs the `sqlite3` command-line tool on the host;
   `sudo` because `./data` belongs to the container's user (uid 65532) with mode 0700:

   <!-- steps: rollback -->
   ```bash
   sudo sqlite3 ./data/ovumcy-sync-community.sqlite "DELETE FROM sessions; DELETE FROM password_reset_tokens;"
   ```

   Then drop the resets that are held for a delay. A build without them has no such table; the
   command then reports `no such table`, and there is nothing to drop:

   ```bash
   sudo sqlite3 ./data/ovumcy-sync-community.sqlite "DELETE FROM pending_password_resets;"
   ```

5. Start the server, then check it as in step 6 of the upgrade; `IMAGE` must show the old digest:

   <!-- steps: rollback -->
   ```bash
   docker compose up -d
   ```

## Upgrading from v0.3.0

v0.3.0 is the last release before a long run of hardening; the full list is in
[CHANGELOG.md](../CHANGELOG.md). What an operator has to act on:

1. **Migrations `0009` to `0013` run on the first `migrate`** (TOTP failure windows, session to
   device binding, entitlement-signal ordering, expiry and lapsed-sweep indexes). On a large
   database the index builds can take minutes; `migrate` has no time limit.
2. **Settings v0.3.0 accepted that now stop startup and `migrate`,** each with an error naming
   the variable (never its value). Fix them before the upgrade window:
   - `FIELD_ENCRYPTION_KEY` whose decoded bytes are all zero. Replace it with
     `openssl rand -hex 32`; 2FA owners then sign in with a recovery code and re-enroll
     ([troubleshooting.md](troubleshooting.md)).
   - `METRICS_ENABLED=true` without `METRICS_BEARER_TOKEN`, or a `METRICS_BEARER_TOKEN` or
     `MANAGED_BRIDGE_TOKEN` shorter than 32 bytes, or the two tokens equal.
   - An `ALLOWED_ORIGINS` entry that is not exactly `scheme://host[:port]` (`*`, `null`, a
     trailing `/` or a path).
   - A public IPv4 range wider than /12 in `TRUSTED_PROXY_CIDRS`.
   - `LAPSED_ACCOUNT_GRACE_PERIOD` under `24h`.
   - A `DB_PATH` that carries its own `_txlock`.
   - With the Caddy example: an unset `SYNC_SITE_ADDRESS` (it no longer defaults to plain-HTTP
     `:80`).
3. **Rate-limit defaults moved.** The credential routes now default to 5 requests per 15 minutes
   (`AUTH_RATE_LIMIT_*`); sync routes have their own `SYNC_RATE_LIMIT_*` (default 10 per minute).
   If you set `AUTH_RATE_LIMIT_*` to loosen sync throttling, move that to `SYNC_RATE_LIMIT_*`.
4. **Compose hardening.** Containers run with a read-only root filesystem and no capabilities; an
   override that writes outside `/data` in the app container needs its own `tmpfs` or volume.
   Compare your override files with the new `docker-compose.yml`.
5. **Clients.** Requests with a body must be sent as `application/json`; account deletion,
   recovery-key replacement and (on a 2FA account) device removal need step-up credentials. The
   current Ovumcy app does all of this; an older or third-party client may not.
6. **Database file mode.** A database created by an early release kept the process umask (commonly
   0644). The server now sets an existing database file, and any `-wal`/`-shm` beside it, to
   0600 at startup; no action is needed unless another local user or a backup job relied on
   reading the file. A file owned by another user (a bind mount with group write) keeps its
   mode; tighten it by hand. Windows is unchanged.
7. **Rollback.** An image-only rollback to v0.3.0 is not safe (next section): keep the backup you
   took before `migrate`.
7. **A blob v0.3.0 stored ahead of the server clock.** A generation more than 15 minutes ahead
   is now refused. One already stored up to a year ahead (a device whose clock ran fast) refuses
   older writes as `stale_generation` until the server clock passes it; a client that sends that
   generation plus one with `expected_generation` set to it writes at once. One stored more than
   a year ahead is replaced by the next valid write.

## Startup refusals added after v0.4.0

These values used to be accepted and now stop startup (every command, `migrate` included), naming
the variable and never its value. Check them before pulling the new image:

- `LAPSED_ACCOUNT_SWEEP_MAX_DELETES=0`: unset the variable for no cap, or give a positive number.
- `AUTH_RATE_LIMIT_WINDOW` / `SYNC_RATE_LIMIT_WINDOW` above `24h`.
- `MAX_BLOB_BYTES` above `67108864` (64 MiB).
- `ALLOWED_HOSTS` set to a value that lists no host (`,` or only spaces): list the names, or unset
  it. An entry with a default port (`name:80`, `name:443`) is refused too: browsers never send it,
  so list the bare name.
- `DB_PATH` with a query that sets `foreign_keys`, `busy_timeout`, `journal_mode` or
  `secure_delete` through `_pragma` (the server forces them on every connection).
- `FIELD_ENCRYPTION_KEY` that is a short repeating pattern (such as an example key copied from a
  snippet): generate one with `openssl rand -hex 32`. Changing the key makes already-enrolled TOTP
  secrets unreadable, so an account that enrolled under such a key must disable 2FA first, or
  re-enroll after the key is replaced.
- `FIELD_ENCRYPTION_KEY` with fewer than 16 distinct byte values, refused by `serve` only and only
  while no account has a stored TOTP secret: generate a new one. With a stored secret the server
  starts and warns; rotate the key as described in [self-hosting.md](self-hosting.md). Do not leave
  it: once the last stored secret is gone (2FA switched off, a reset, a deleted account), the next
  start is refused. From migration 0023 on list the weak key in `FIELD_ENCRYPTION_KEY_PREVIOUS` for
  the first start with the new one, also when no secret is stored: the server's sign-in keys are
  encrypted under it.
- `PASSWORD_RESET_TOTP_DELAY` outside `24h` to `720h`.
- `INACTIVE_ACCOUNT_RETENTION` under `720h` (other than `0`) or not a duration (`90d`; write
  `2160h`). The stock `docker-compose.yml` did not pass this variable at first, so a value left in
  your `.env` takes effect now: a valid one permanently erases accounts unused for that long. Unset
  it if you do not want that.
- `MANAGED_BRIDGE_TOKEN` / `METRICS_BEARER_TOKEN` with fewer than 8 distinct characters or a
  placeholder word (`changeme`, `example`, `placeholder`, `replace-me`).

Behavior changes in the same release: a TOTP code must be exactly 6 digits once outer spaces
are dropped (an inner space no longer verifies), and a `managed` session's step-up refusal answers
`403 managed_account_step_up` instead of `500`.

## Upgrading past v0.4.0: migrations 0014 and 0015

Migration 0014 adds the managed-bridge revoke stamp (`accounts.sessions_revoked_as_of`); 0015 adds
`managed_revoke_tombstones`, which keeps that stamp for an account id the server holds no account for (not created yet, or erased). The expired-rows sweep drops a tombstone once it is more than 30 days old (the migration's own comment predates both).
After they run, a v0.4.0 image refuses the database at startup (the schema-ahead check), so rolling back means
restoring the backup taken before `migrate`, not swapping the image alone. Self-hosted deployments
that never set `MANAGED_BRIDGE_TOKEN` see no behaviour change.

`POST /managed/accounts/{account_id}/sessions/revoke` now reads an optional JSON body
(`{"as_of": …}`) and refuses unknown fields: a body v0.4.0 ignored, such as `{"reason":"x"}`,
answers `400 invalid_json` and revokes nothing. No body, or an empty one, behaves as before.

## Upgrading to the delayed password reset (migration 0019)

Breaking for clients: `POST /auth/reset-password` on a TOTP-enrolled account without a current TOTP
`code` no longer resets at once. It answers `200` with `reset_state: "pending"` and `effective_at`,
and the account stays as it is until `PASSWORD_RESET_TOTP_DELAY` (default `48h`, allowed `24h` to
`720h`; a value outside that range stops startup) has passed. With a valid `code` the reset is
immediate and keeps TOTP. A held reset turns TOTP off when it takes effect, so the next reset is held
only after a new enrollment. Clients read `reset_state` instead of treating every `200` as done, and
use the new `GET /account/pending-reset` and `DELETE /account/pending-reset` to show or cancel a
held reset. Migration 0019 adds `pending_password_resets`; rolling back the image leaves the table
unused, but a database already migrated is refused by older builds, so restore the pre-upgrade
backup as described below.

## Upgrading to sync protocol 2 (migration 0020)

Migration 0020 adds three empty tables, `device_registry_entries`, `epoch_key_deliveries` and
`recovery_packages_v2`, and changes no existing row. `GET /sync/capabilities` gains
`protocol_versions` (`[1, 2]`; for a managed account see the next section) and `features`.

An account changes only when its app stores a signed device registry with the new `POST /sync/state`.
Until then every route answers as before. From then on the account takes protocol 2 writes only: an
older app version on another phone stops syncing (its writes answer `409 protocol_2_required`) until
that phone is updated.

An app may also replace the recovery package alone, with `package_replacement` in `POST /sync/state`.
This needs no migration and no setting. In the security log such a write has the `operation`
`package_replacement`; a log filter that lists the known words needs this one too.

An older image refuses the migrated database at startup, so rolling back means restoring the backup
taken before `migrate`. Everything stored since that backup is lost with it, device registries
included. A phone that still holds its own copy sends its registry and backup again to the server.

## Upgrading the managed bridge to sync protocol 2 (migration 0021)

Migration 0021 adds the column `accounts.bridge_state_writes` (0 for every existing account) and
three empty tables, `managed_expected_entries`, `replaced_registry_entries` and
`managed_state_permissions`. Without `MANAGED_BRIDGE_TOKEN` nothing else changes.

A managed account keeps protocol 1 only (`protocol_versions` `[1]`) until its managed service sends
`state_permissions: true` with a session mint. If the managed service is rolled back, accounts without
a signed device registry return to protocol 1 at their next mint; the others keep protocol 2, but
cannot change the recovery phrase or start over until it is back. Upgrade this server before the
managed service: an older server answers `400 invalid_json` to the new mint fields, while an older
managed service works with this server as before.

An older image refuses the migrated database, so rolling back means restoring the backup taken
before `migrate`.

## Upgrading to the list of backup headers (migration 0022)

Take a backup of the database before `migrate`, as for every upgrade. Migration 0022 adds one empty
table, `backup_headers`, and changes no existing row. From then on each protocol 2 backup leaves its
signed header there, 206 bytes and at most 1,024 per account (about 250 KB). Backups stored before
the upgrade get no header. `GET /sync/capabilities` lists the new route as `header_log` in
`features`.

An older image refuses the migrated database, so rolling back means restoring the backup taken
before `migrate`. A restored database also lacks the headers stored since that backup. A phone that
knows a later backup finds this gap; it still can upload.

## Phone names leave accounts with a device registry

No migration. Once an account has a signed device registry, the server stores an empty
`device_label` for its devices. Names stored before go with the first registry entry; ones that an
older build or a restored database left there go with the account's next attach, backup or managed
sign-in. The names are in the registry, encrypted, so an app without sync protocol 2 lists these
devices without a name. A backup of the database made earlier still holds the old names. Rolling
back the image does not bring them back.

## Upgrading to the server's sign-in keys (migration 0023)

Take a backup of the database before `migrate`, as for every upgrade. Migration 0023 adds two empty
tables, `opaque_server_keys` and `opaque_used_tickets`, and changes no existing row. They belong to a
sign-in with OPAQUE (RFC 9807), in which the server never sees the password. An account registered
that way has a registration record in the place of its bcrypt hash. Every other account goes on
signing in with its password, until a password reset with the recovery code gives it a record. No
released app uses the new sign-in yet.

**An older server cannot sign in an account with a record.** It does not know the record and answers
as for a wrong password. An account that has one needs a password reset with the recovery code after
going back to such a server.

The first start of `serve` after `migrate` makes the server's own sign-in keys and stores them in the
database. From then on:

- **With `FIELD_ENCRYPTION_KEY` set**, the keys are encrypted under it, and `serve` needs it at every
  start. Without the variable, or with another value, `serve` exits with `sign_in_keys_locked` and
  changes nothing. This is new: before, the variable could be removed to switch 2FA off, and a wrong
  value stopped only the accounts with 2FA.
- **Without the variable**, the keys are stored readable, and every start logs a warning. A copy of
  the database is then enough to guess passwords of accounts that sign in with OPAQUE. Set the
  variable (`openssl rand -hex 32`) and restart while no backup runs: the start encrypts the keys. If
  it logs that the checkpoint was blocked by a concurrent connection, restart once more, because the
  database files can still hold the readable keys until then. Copies of the database made before that
  still hold them, so destroy those copies.
- **A backup is the database and the key together.** Keep the key in a separate place, and note which
  key belongs to which backup. See [backup-restore.md](backup-restore.md).
- **Changing the key** needs the old value in `FIELD_ENCRYPTION_KEY_PREVIOUS` for the next start,
  which encrypts the sign-in keys under the new one. The steps, also for a key that leaked, are in
  [self-hosting.md](self-hosting.md) ("Operational Notes").
- **If the key is lost**, `ovumcy-sync-community replace-sign-in-keys` makes new sign-in keys. See
  [troubleshooting.md](troubleshooting.md).
- **If the sign-in keys are gone from the database** while accounts already sign in with OPAQUE, `serve`
  exits with `sign_in_keys_missing` and makes no new ones by itself.

**If `ALLOWED_HOSTS` is set, list every name and address that people type into the app.** The new
sign-in tells the server which name the app connected to, and a server with the list refuses any other
with `server_name_not_allowed`. IP addresses and `localhost` count here, although the `Host` check lets
them pass. Someone who opens the server by its address or by a second name cannot sign in there until
that entry is in the list. An IPv6 address may stand in it, in brackets when a port follows. The same
goes for a password change and every other action that asks for the password again.

**`AUTH_RATE_LIMIT_COUNT=1` is too low for the new sign-in.** Its password change costs two attempts,
so with `1` it always answers 429. Set `2` or more; the default is `5`.

An older image refuses the migrated database, so rolling back means restoring the backup taken
before `migrate`.

## Restarts end the sessions of managed accounts

From the first release after v0.4.7, every start of `serve` ends all sessions of managed accounts and
every open state permission before it listens, and logs the number of sessions. A database restored
from a backup would otherwise accept the sessions of its time again. Self-hosted accounts stay signed
in; `migrate` and the other commands end nothing.

- The managed service issues a new session when an app next syncs. A managed sync that is running
  during the restart gets a `401`, and the app may then ask that person to sign in again. Restart
  when few people sync.
- Run one `serve` per database. If a second one starts while the first still runs, it ends the
  sessions the first has just issued, and those clients get a `401` once more.
- The start takes longer the more managed sessions are stored: 200,000 took 10 to 25 seconds on a
  busy desktop. The step has no time limit of its own. Whatever supervises the server must not
  stop it meanwhile: a step cut short ends nothing, and the next start begins it again.
- If the step fails, for example because another process holds the database's write lock or the disk
  is full, `serve` exits with `end managed sessions: ...` and ends nothing. Fix the cause and start it
  again.

## Rollback limits

- Migrations are forward-only; there are no down-migrations.
- A rollback is a pair: the older image **and** the database backup taken before the upgrade.
  Writes made after the upgrade are not in that backup and are lost on restore.
- If losing those writes is unacceptable, fix forward on the newer build instead of rolling back.
- Builds after v0.3.0 refuse a database a newer build migrated: they exit at startup, and a
  running older process turns `503 not_ready` once a newer image migrates the volume.
- **v0.3.0 and earlier do not check.** Started on a database a newer build migrated, v0.3.0
  serves and writes on a schema it does not know. Rolling back to v0.3.0 always means restoring
  the pre-upgrade backup first; never start it on the migrated volume.
- Restore `FIELD_ENCRYPTION_KEY` to the value that matches the restored data. From migration 0023 on
  `serve` does not start with another one.
- **A restore also undoes security changes made since the backup.** Sessions signed out or revoked
  since then work again until they expire, and a changed password, recovery code or 2FA setup is back
  to its old value; an account deleted since then is back too, and so is a recovery-code reset the
  owner has cancelled, which would then complete at a later sign-in and remove 2FA. `serve` ends the
  sessions of managed accounts by itself (see above), but only from the first release after v0.4.7, and
  never those of self-hosted accounts. So after `migrate` and before you start the server on the
  restored file, end every session and drop every waiting reset with the commands in step 4 of
  "Rollback procedure" above. Tell account owners to repeat any password,
  recovery-code or 2FA change they made after the backup, first of all one made because a
  credential had leaked.

Symptoms during an upgrade are covered in [troubleshooting.md](troubleshooting.md).
