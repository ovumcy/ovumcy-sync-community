# Backup And Restore Runbook

This runbook is for the self-hosted `ovumcy-sync-community` baseline:

- one service instance;
- one SQLite database under `/data`;
- HTTPS terminated at the edge.

## What Needs Backup

Back up the SQLite database or the entire `/data` volume as sensitive operational state.

The backup contains:

- account and session metadata;
- device metadata;
- encrypted blob metadata;
- ciphertext blobs;
- wrapped recovery-key package metadata;
- the signed device registry, the sealed epoch keys and the headers of the newest backups (empty until
  an app that uses sync protocol 2 stores them);
- the server's own sign-in keys, encrypted under `FIELD_ENCRYPTION_KEY`, or readable on a server
  without that variable.

It does not contain plaintext health data, recovery phrases, or client master keys.

### The Database And `FIELD_ENCRYPTION_KEY` Belong Together

A backup of the database works only with the `FIELD_ENCRYPTION_KEY` the server used when it was made.
Without that value the restored server does not start (`sign_in_keys_locked`), and the 2FA secrets in
it cannot be read.

- Back up the key too, but in another place: a password manager or a secret store, never next to the
  database file. Whoever holds both can read the 2FA secrets and guess passwords of accounts that
  sign in with OPAQUE without asking the server.
- After you change the key, keep the old value for as long as you keep backups made with it.
- A backup made while the variable was not set holds the sign-in keys readable. Once you have set the
  variable and restarted, make a new backup and destroy the old ones.

## Before You Start

1. Make sure the service is healthy before the backup window.
2. Prefer a consistent filesystem or volume snapshot.
3. If you do not have snapshot support, either stop the service or take a
   WAL-consistent copy (see below) — merely pausing new requests is not enough.

> **The database runs in WAL mode.** Recent writes live in the `-wal` sidecar
> until they are checkpointed into the main `.sqlite` file. Copying only
> `./data/ovumcy-sync-community.sqlite` while the service is running — even with
> writes paused — silently drops everything still in the `-wal` file. Use one of
> the WAL-safe methods below, not a bare copy of the main file.

## Simple Backup Flow

For the repository's default Docker Compose layout, the SQLite file lives under `./data/ovumcy-sync-community.sqlite` on the host.

Pick one WAL-safe method:

- **Service stopped.** Stop the container first (a clean shutdown checkpoints
  the WAL), then copy `./data/ovumcy-sync-community.sqlite`. The shutdown logs
  `close database: wal checkpoint blocked by a concurrent reader/writer ...`
  if some other connection to the database file — a second `sqlite3` shell, a
  monitoring or replication tool, another process pointed at the same file —
  held the checkpoint back. Check the shutdown logs for that line before
  trusting the copy: if it's there, the file is not self-contained — close
  the other connection and stop the service again, or fall back to one of the
  service-running methods below.
- **Volume snapshot.** A filesystem or volume snapshot (LVM, ZFS, btrfs, a
  cloud disk snapshot) that captures the whole `./data` directory at one
  instant is consistent, the way the files are after a power cut: keep the
  `.sqlite`, `-wal` and `-shm` files of that snapshot together and restore them
  together. Copying the three files one after another from a running service
  is **not** a snapshot — writes and checkpoints land between the copies, and
  the result can be inconsistent.
- **Service running.** Produce a single self-contained file with SQLite's
  `VACUUM INTO`, opened read-only so the backup neither checkpoints the live
  database nor creates sidecar files of its own:

  ```bash
  sudo mkdir -p ./backup
  sudo sqlite3 -readonly ./data/ovumcy-sync-community.sqlite \
    "VACUUM INTO './backup/ovumcy-sync-community.sqlite'"
  ```

  `sudo` because `./data` belongs to the container's user (uid 65532) with
  mode 0700. The output is a consistent copy of the last committed state, with
  no `-wal` or `-shm` to carry along; the target file must not exist yet.
  It needs the `sqlite3` command-line tool (3.27 or newer) on the host; the
  server image does not ship it.

Store the backup with the same care you would use for other sensitive application metadata.

Note which image tag was running when the backup was taken. A backup and the build that produced it are a pair: the database can be migrated forward onto a newer build, but a build must never be pointed at a database a *newer* build already migrated. Builds after v0.3.0 refuse to start on one rather than serve on a schema they do not embed (see [self-hosting.md](self-hosting.md#upgrading-and-rolling-back)); v0.3.0 and earlier do not check and would serve on it, so rolling back to them always starts from the pre-upgrade backup. Taking the backup **before** running `migrate` on an upgrade is what keeps a rollback possible at all.

## Simple Restore Flow

1. Put the right build in place. It must be the one that made the backup, or a newer one. If you run a
   published image, set `SYNC_IMAGE` in `.env` to it and run `docker compose pull`; if you build from
   the source, check out its tag and run `docker compose build` (see
   [upgrading.md](upgrading.md#which-image-your-server-runs)). Without this the commands below use the
   build that ran last. Then stop the service: `docker compose stop ovumcy-sync-community`.
2. Restore the SQLite file into `./data/ovumcy-sync-community.sqlite` or your chosen `/data` location. Restore a volume snapshot's `-wal` and `-shm` sidecars together with it; for a single-file backup (service stopped or `VACUUM INTO`), delete any stale `ovumcy-sync-community.sqlite-wal` and `-shm` left in that directory: a leftover sidecar from the replaced database would be replayed against the restored file. The compose `init-data-perms` step hands the restored files back to uid 65532 on the next `docker compose run` or `up`.
3. Run the explicit migration step for the restored database:

```bash
docker compose run --rm ovumcy-sync-community migrate
```

   If this step reports `database schema is ahead of this binary`, the restored
   file was migrated by a newer build than the image you are running. Nothing
   has been changed — `migrate` refuses before touching the database. Run the
   build named in the message, or restore a backup that predates that upgrade.
   Do not try to force the older image onto it: `serve` refuses the same way,
   and the refusal is what stops it from operating on a schema it cannot
   interpret. v0.3.0 and earlier do not show this message — they run on a
   newer schema without complaint — so before starting one of them, make sure
   the file you restored is the backup taken before the upgrade.

4. End the sessions and waiting password resets the backup brought back. The
   restore undoes every sign-out, revoke and credential change made since the
   backup; the commands are in step 4 of [upgrading.md](upgrading.md#rollback-procedure), and
   what to tell account owners is there under "Rollback limits". From the first release after
   v0.4.7, `serve` ends the sessions of managed accounts by itself when it
   starts; an older image does not, and the sessions of self-hosted accounts end
   only by this step.

5. Set `FIELD_ENCRYPTION_KEY` to the value this backup was made with. If you have changed the key
   since, set the present value and list the old one in `FIELD_ENCRYPTION_KEY_PREVIOUS`; the start then
   encrypts the sign-in keys under the present one. If the value is lost, see `sign_in_keys_locked` in
   [troubleshooting.md](troubleshooting.md).

6. Start the service again:

```bash
docker compose up -d
```

7. Verify:
   - `docker compose ps` shows the image you put in place in step 1
   - `GET /readyz` returns `200`
   - account login still works
   - `GET /sync/blob` and `GET /sync/recovery-key` still work for a known test account

## Restore Drill Recommendation

Do at least one restore drill before you rely on this server operationally:

1. copy a real backup to a disposable environment;
2. run an integrity check on the restored file **before** trusting it:

   ```bash
   sqlite3 ./data/ovumcy-sync-community.sqlite "PRAGMA integrity_check"
   ```

   It must print `ok`. `migrate` does not scan table data — it can succeed on a
   file whose data pages are corrupt — so a green `migrate` is not proof the
   restore is intact. It is also not proof the backup itself was WAL-complete:
   a bare copy taken while data was still sitting in an uncheckpointed `-wal`
   is a structurally valid, merely stale file, and `integrity_check` reports
   `ok` on it the same as it would on a complete one — this step catches
   page-level corruption, not a missed checkpoint (see the shutdown-log note
   above);
3. run `migrate`;
4. start `serve` with the `FIELD_ENCRYPTION_KEY` from the place where you keep it, not from the
   running server: this proves that the key you kept opens this backup;
5. verify `readyz`;
6. log in with a non-production test account or a staged copy of a real account;
7. confirm blob and recovery-key round trips.

## Metrics Note

If you enable `/metrics`, treat it as an operator endpoint:

- it always requires `METRICS_BEARER_TOKEN` (startup refuses metrics without one);
- keep it internal when possible;
- or block it at the reverse proxy and scrape the backend container directly from your private network.
