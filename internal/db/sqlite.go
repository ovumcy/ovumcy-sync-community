package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB

	// now is the clock the in-transaction session guard reads expires_at
	// against; time.Now outside tests (SetClockForTests).
	now func() time.Time

	// sessionIdleTTL ends a session whose last_seen_at is older than it, in
	// the same guards that check expires_at; zero (the default) disables the
	// idle bound. SetSessionIdleTTL sets it once at startup, before the store
	// serves requests.
	sessionIdleTTL time.Duration

	// ready caches CheckReady's last answer; see readinessCacheTTL.
	ready struct {
		mu        sync.Mutex
		checkedAt time.Time
		err       error
		// inflight is closed when the one running check has stored its answer.
		inflight chan struct{}
		// epoch moves on forgetReadiness, so a check started before it cannot
		// store a stale answer after it.
		epoch uint64
		// check replaces checkReadyUncached in tests.
		check func(context.Context) error
		// ttl replaces readinessCacheTTL in tests when non-zero.
		ttl time.Duration
		// loggedReason is the not-ready reason logged last, at loggedAt; empty
		// while ready.
		loggedReason string
		loggedAt     time.Time
	}
}

// SetSessionIdleTTL sets the inactivity bound every session guard applies;
// zero or negative disables it. Called once at startup, not concurrently with
// store calls.
func (s *Store) SetSessionIdleTTL(idle time.Duration) {
	s.sessionIdleTTL = max(idle, 0)
}

// SessionIdleTTL reports the bound SetSessionIdleTTL set (zero: disabled).
func (s *Store) SessionIdleTTL() time.Duration {
	return s.sessionIdleTTL
}

// liveWindow is the instant and idle bound a session guard judges a session
// against.
func (s *Store) liveWindow() liveWindow {
	return liveWindow{now: s.now(), idle: s.sessionIdleTTL}
}

// SetClockForTests replaces the clock the session guard reads, for a test
// that mints sessions under a fixed clock; the returned function restores it.
// Not safe concurrently with store calls.
func (s *Store) SetClockForTests(now func() time.Time) (restore func()) {
	previous := s.now
	s.now = now
	return func() { s.now = previous }
}

// readinessTTL is the cache lifetime; the caller holds s.ready.mu.
func (s *Store) readinessTTL() time.Duration {
	if s.ready.ttl > 0 {
		return s.ready.ttl
	}
	return readinessCacheTTL
}

// readinessCacheTTL is how long one CheckReady answer is reused. /readyz is
// public and exempt from rate limits, and the pool holds one connection, so
// without it a flood of probes queues every request behind schema queries.
// One second is far below any healthcheck interval.
const readinessCacheTTL = time.Second

// readinessCheckTimeout bounds the one shared check, which runs detached from
// the caller that started it: a caller giving up must not void the answer
// the others wait for. A check that runs out of time is a not-ready answer.
const readinessCheckTimeout = 5 * time.Second

// readinessLogInterval is how often one unchanged not-ready reason is logged
// again: /readyz is public and unlimited, so a line per answer would let anyone
// fill the log.
const readinessLogInterval = 5 * time.Minute

func Open(path string) (*Store, error) {
	if err := refuseForcedPragmaOverride(path); err != nil {
		return nil, err
	}
	inMemory := isInMemoryPath(path)
	if !inMemory {
		filename := plainDBFilename(path)
		if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
		if err := createPlainDBFileOwnerOnly(filename); err != nil {
			return nil, err
		}
	}

	database, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err) // codecov:ignore -- database/sql.Open validates only that the driver name is registered; it never dials the DSN (that happens lazily on first use, exercised by the "configure sqlite" Ping just below). "sqlite" is always registered via the blank modernc.org/sqlite import, so this can only fail on a broken build, not any runtime path input. Cannot occur in practice.
	}

	// An in-memory database lives and dies with its one connection: retiring
	// it would silently start over on an empty, unmigrated database.
	if !inMemory {
		database.SetConnMaxLifetime(30 * time.Minute)
	}
	database.SetMaxIdleConns(1)
	database.SetMaxOpenConns(1)

	// The driver runs the DSN pragmas when it dials a connection, so dialing
	// one here surfaces a bad DSN at startup instead of on the first request.
	if err := database.Ping(); err != nil {
		_ = database.Close()
		return nil, fmt.Errorf("configure sqlite: %w", err)
	}

	return &Store{db: database, now: time.Now}, nil
}

func isInMemoryPath(path string) bool {
	if strings.HasPrefix(path, ":memory:") || strings.HasPrefix(path, "file::memory:") {
		return true
	}
	_, query, hasQuery := strings.Cut(path, "?")
	return hasQuery && strings.Contains("&"+query+"&", "&mode=memory&")
}

// windowsURIPaths is whether SQLite drops the `/` before a drive letter
// (`file:///C:/data/sync.db` and `/C:/data/sync.db` open `C:/data/sync.db`):
// its Windows VFS does for any filename, a POSIX one keeps `/C:/…` as an
// absolute path.
var windowsURIPaths = runtime.GOOS == "windows"

// plainDBFilename is the file SQLite opens for path: the path itself up to its
// query, or for a `file:` URI the part after the scheme (and an authority),
// percent-decoded as SQLite does.
func plainDBFilename(path string) string {
	name := plainDBURIPath(path)
	if windowsURIPaths && len(name) >= 3 && name[0] == '/' && name[2] == ':' && isASCIILetter(name[1]) {
		return name[1:]
	}
	return name
}

func isASCIILetter(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z')
}

func plainDBURIPath(path string) string {
	name, _, _ := strings.Cut(path, "?")
	rest, isURI := strings.CutPrefix(name, "file:")
	if !isURI {
		return name
	}
	if after, ok := strings.CutPrefix(rest, "//"); ok {
		rest = after
		if i := strings.Index(rest, "/"); i >= 0 {
			rest = rest[i:]
		}
	}
	if decoded, err := url.PathUnescape(rest); err == nil {
		rest = decoded
	}
	return rest
}

// createPlainDBFileOwnerOnly creates a missing database file as 0600 before
// SQLite opens it: SQLite would create it under the process umask (commonly
// 0644), and it gives the -wal and -shm files the main file's mode. An
// existing file is tightened to 0600 when group or other bits are set.
func createPlainDBFileOwnerOnly(filename string) error {
	file, err := os.OpenFile(filename, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- DB_PATH is operator config
	if err != nil {
		return fmt.Errorf("create db file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close db file: %w", err) // codecov:ignore -- closing a just-opened regular file does not fail.
	}
	return tightenDBFileModes(filename)
}

// tightenDBFileModes drops group and other access from a database file that
// predates owner-only creation (it kept the process umask's 0644) and from an
// existing -wal/-shm sidecar, which copy the main file's mode. A file already
// owner-only is left alone; Windows has no POSIX modes to tighten.
func tightenDBFileModes(filename string) error {
	// codecov:ignore:start -- CI runs on Linux; the Windows branch has no POSIX mode to test.
	if runtime.GOOS == "windows" {
		return nil
	}
	// codecov:ignore:end
	for _, path := range []string{filename, filename + "-wal", filename + "-shm"} {
		info, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("stat db file: %w", err) // codecov:ignore -- the main file was just opened; a stat failing other than not-exist needs a broken filesystem.
		}
		if info.Mode().Perm()&0o077 == 0 {
			continue
		}
		if err := os.Chmod(path, 0o600); err != nil {
			// A file owned by another uid (a bind mount with group write) keeps
			// its mode, as before this tightening, rather than stopping startup.
			// codecov:ignore:start -- needs a file owned by another uid, which a test process cannot create.
			if errors.Is(err, os.ErrPermission) {
				continue
			}
			// codecov:ignore:end
			return fmt.Errorf("tighten db file mode: %w", err) // codecov:ignore -- chmod fails other than EPERM only on a broken filesystem.
		}
	}
	return nil
}

// connectionPragmas run on every connection the pool dials. They live in the
// DSN, not in a one-off Exec, because foreign_keys and busy_timeout are
// per-connection settings and SetConnMaxLifetime replaces the connection such
// an Exec configured: from then on writes would run with foreign keys off and
// no busy wait. secure_delete zeroes freed pages, so a deleted account's
// ciphertext and hashes do not linger in a copied database file.
//
// _txlock=immediate makes every BeginTx a BEGIN IMMEDIATE: the write lock is
// taken (or waited for, under busy_timeout) at begin. A deferred transaction
// that reads, and then writes after another process (`migrate`,
// `purge-lapsed-accounts`, a backup) committed, fails with SQLITE_BUSY_SNAPSHOT,
// which busy_timeout cannot wait out.
const connectionPragmas = "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=secure_delete(1)&_txlock=immediate"

// sqliteDSN appends connectionPragmas to the configured path. modernc.org/sqlite
// splits the DSN at the first '?' and opens everything before it as a plain
// filename, so spaces, '%', '#' and Windows drive paths need no escaping; a
// path that already carries a query keeps it and gains the pragmas after it.
func sqliteDSN(path string) string {
	if strings.Contains(path, "?") {
		return path + "&" + connectionPragmas
	}
	return path + "?" + connectionPragmas
}

// refuseForcedPragmaOverride rejects a path whose own query sets _txlock (the
// driver reads the first _txlock in the DSN, so the path's value would win
// over connectionPragmas' immediate and bring back SQLITE_BUSY_SNAPSHOT) or a
// pragma connectionPragmas forces.
func refuseForcedPragmaOverride(path string) error {
	_, query, found := strings.Cut(path, "?")
	if !found {
		return nil
	}
	// A query the driver cannot parse fails its own "configure sqlite" check.
	values, err := url.ParseQuery(query)
	if err != nil {
		return nil
	}
	if values.Has("_txlock") {
		return errors.New("database path must not set _txlock: every transaction takes the write lock at begin")
	}
	for _, pragma := range values["_pragma"] {
		name := strings.ToLower(strings.TrimSpace(pragma))
		if end := strings.IndexAny(name, "(= "); end >= 0 {
			name = strings.TrimSpace(name[:end])
		}
		if slices.Contains(forcedPragmaNames, name) {
			return fmt.Errorf("database path must not set the %s pragma: the server forces it on every connection", name)
		}
	}
	return nil
}

// forcedPragmaNames are the pragmas connectionPragmas sets; a path's own
// _pragma for one of them would run beside the forced value on every
// connection and could weaken it.
var forcedPragmaNames = []string{"busy_timeout", "foreign_keys", "journal_mode", "secure_delete"}

func (s *Store) Close() error {
	defer s.forgetReadiness()
	// PRAGMA wal_checkpoint(TRUNCATE) returns one row (busy, log,
	// checkpointed) rather than signalling failure the way a normal
	// statement does: busy != 0 means another connection's open read or
	// write transaction blocked the truncate, so the -wal sidecar still
	// holds data the main file does not. That must be read with QueryRow,
	// not Exec, or a blocked checkpoint is silently indistinguishable from
	// a clean one — and the backup runbook's "a clean shutdown checkpoints
	// the WAL" assumption (docs/backup-restore.md) would go unverified.
	var checkpointErr error
	if s.db != nil {
		var busy, walPages, checkpointedPages int
		if err := s.db.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE);`).Scan(&busy, &walPages, &checkpointedPages); err != nil {
			checkpointErr = fmt.Errorf("wal checkpoint: %w", err)
		} else if busy != 0 {
			checkpointErr = fmt.Errorf("wal checkpoint blocked by a concurrent reader/writer (busy=%d log=%d checkpointed=%d): the closed database file may not be self-contained", busy, walPages, checkpointedPages)
		}
	}
	return errors.Join(checkpointErr, s.db.Close())
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) ApplyMigrations(ctx context.Context) error {
	return applyMigrations(ctx, s.db)
}

func (s *Store) SchemaReady(ctx context.Context) (bool, error) {
	return schemaReady(ctx, s.db)
}

// CheckReady reports whether the store can serve traffic right now: the
// database still answers, and the schema it holds is exactly the one this
// build embeds. It backs the /readyz probe, so it stays at the two small
// statements schemaReady already runs — a sqlite_master lookup and the
// schema_migrations name set, a handful of short TEXT rows — cheap enough to
// poll on the container healthcheck's interval.
//
// It is schema-aware on purpose. A liveness answer proves only that the HTTP
// loop is running, and the boot-time schema gate proves nothing after boot: a
// newer image running `migrate` against the same volume moves the schema out
// from under this still-running process, which would then keep serving
// traffic on a schema no code in this build understands. The same name-set
// comparison that refuses such a database at startup refuses it here, so the
// process reports unready instead of healthy.
//
// Callers within readinessCacheTTL of a completed check share its answer, and
// concurrent callers wait for the one check in flight instead of each queuing
// its own statements. Each caller waits only as long as its own context
// allows; the check itself runs to its answer, which is cached for the rest.
func (s *Store) CheckReady(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for {
		s.ready.mu.Lock()
		if !s.ready.checkedAt.IsZero() && time.Since(s.ready.checkedAt) < s.readinessTTL() {
			err := s.ready.err
			s.ready.mu.Unlock()
			return err
		}
		done := s.ready.inflight
		if done == nil {
			done = make(chan struct{})
			s.ready.inflight = done
			check := s.ready.check
			if check == nil {
				check = s.checkReadyUncached
			}
			// Detached from the first caller entirely: its request values
			// must not stay alive for the check's timeout.
			go s.runReadinessCheck(context.Background(), check, s.ready.epoch, done) // #nosec G118 -- detached on purpose, bounded by readinessCheckTimeout
		}
		s.ready.mu.Unlock()

		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *Store) runReadinessCheck(ctx context.Context, check func(context.Context) error, epoch uint64, done chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, readinessCheckTimeout)
	defer cancel()
	// The check runs outside the HTTP server's panic recovery: a panic is a
	// not-ready answer, not a crashed process with its waiters left hanging.
	err := func() (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				// The type only: the reason is logged, and a panic value can
				// carry anything.
				err = fmt.Errorf("readiness check panicked: %T", recovered)
			}
		}()
		return check(ctx)
	}()

	report := func() {}
	s.ready.mu.Lock()
	if s.ready.epoch == epoch {
		s.ready.checkedAt = time.Now()
		s.ready.err = err
		report = s.readinessReport(err)
	}
	if s.ready.inflight == done {
		s.ready.inflight = nil
	}
	s.ready.mu.Unlock()
	report()
	close(done)
}

// readinessReport decides what one answer adds to the log and returns the call
// that writes it, to be made without the lock. The caller holds s.ready.mu.
//
// It sits here and not in the /readyz handler because a caller may give up
// before the check has its answer. No request value reaches the check, so its
// error text (the schema gate's or the driver's) carries none.
func (s *Store) readinessReport(err error) func() {
	if err == nil {
		if s.ready.loggedReason == "" {
			return func() {}
		}
		s.ready.loggedReason = ""
		return func() { slog.Info("ready again") }
	}
	reason := err.Error()
	now := time.Now()
	if reason == s.ready.loggedReason && now.Sub(s.ready.loggedAt) < readinessLogInterval {
		return func() {}
	}
	s.ready.loggedReason, s.ready.loggedAt = reason, now
	return func() { slog.Error("not ready", "reason", reason) }
}

func (s *Store) forgetReadiness() {
	s.ready.mu.Lock()
	s.ready.epoch++
	s.ready.checkedAt = time.Time{}
	s.ready.err = nil
	s.ready.inflight = nil
	s.ready.mu.Unlock()
}

func (s *Store) checkReadyUncached(ctx context.Context) error {
	ready, err := schemaReady(ctx, s.db)
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("database schema is not initialized for this build; run `ovumcy-sync-community migrate`")
	}

	return nil
}
