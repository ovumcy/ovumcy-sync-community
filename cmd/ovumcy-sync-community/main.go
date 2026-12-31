package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/api"
	"github.com/ovumcy/ovumcy-sync-community/internal/config"
	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// maxHeaderBytes caps a request's header block well below net/http's 1 MiB
// default: the API's headers are a bearer token and a few short fields.
const maxHeaderBytes = 64 << 10

func newHTTPServer(cfg config.Config, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              cfg.BindAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       cfg.HTTPReadTimeout,
		WriteTimeout:      cfg.HTTPWriteTimeout,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
		// A non-nil empty map keeps the TLS listener on HTTP/1.1: the body
		// limit and blob-slot handling are only exercised there.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		// No flags: the JSON entry carries its own UTC time field. WARN, not
		// ERROR: any client can cause these lines, a failed handshake first.
		ErrorLog: log.New(peerAddressStripper{
			slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn).Writer(),
		}, "", 0),
	}
}

// serverPeerAddress matches the client address net/http writes into its own
// error lines (failed TLS handshakes, recovered panics), which this server
// does not log.
var serverPeerAddress = regexp.MustCompile(`(http: TLS handshake error from|http: panic serving) \S+: `)

// peerAddressStripper removes the client address from net/http's error log
// lines before they reach the process log.
type peerAddressStripper struct{ out io.Writer }

func (w peerAddressStripper) Write(line []byte) (int, error) {
	if _, err := w.out.Write(serverPeerAddress.ReplaceAll(line, []byte("$1 <peer>: "))); err != nil {
		return 0, err
	}
	return len(line), nil
}

func main() {
	// One JSON entry per line with a UTC timestamp, for every log call in the
	// process, the standard-library log package's included.
	slog.SetDefault(logging.NewJSONLogger(os.Stderr))
	if err := run(os.Args[1:]); err != nil {
		// codecov:ignore:start -- ends the process; TestMainLogsAFatalErrorAtErrorLevel runs it in a child process, which the coverage profile does not see.
		logging.Errorf("%v", err)
		os.Exit(1)
		// codecov:ignore:end
	}
}

// logSweepError logs a failed sweep pass. A pass that the shutdown cut short is
// not a failure an alert should fire on.
func logSweepError(ctx context.Context, sweep string, err error) {
	if ctx.Err() != nil {
		logging.Warnf("%s: %v", sweep, err)
		return
	}
	logging.Errorf("%s: %v", sweep, err)
}

func shutdownSignal() <-chan os.Signal {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	return ch
}

func run(args []string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	command := "serve"
	if len(args) > 0 {
		command = args[0]
	}

	switch command {
	case "serve":
		if warning := cfg.DevPlaceholderSecretsWarning(); warning != "" {
			logging.Warnf("WARNING: %s", warning)
		}
		if warning := config.ExposedSecretFilesWarning(); warning != "" {
			logging.Warnf("WARNING: %s", warning) // codecov:ignore -- the warning's text is covered in internal/config; this line only prints it.
		}
		return runServe(cfg)
	case "migrate":
		return runMigrate(cfg)
	case "healthcheck":
		probeTLS, err := healthcheckTLSConfig(cfg)
		if err != nil {
			return err
		}
		return runHealthcheckTLS(cfg.BindAddr, 0, probeTLS)
	case "purge-lapsed-accounts":
		return runPurgeLapsedAccounts(cfg, args[1:], os.Stdout)
	case "replace-sign-in-keys":
		return runReplaceSignInKeys(cfg, args[1:], os.Stdout)
	default:
		return fmt.Errorf("unknown command %q; use `serve`, `migrate`, `healthcheck`, `purge-lapsed-accounts`, or `replace-sign-in-keys`", command)
	}
}

func runMigrate(cfg config.Config) error {
	store, err := db.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			logging.Errorf("close database: %v", closeErr)
		}
	}()

	// No deadline: an index build over a large table may run for minutes, and
	// a cut-short migration only rolls back to be redone. Each lock wait is
	// already bounded by busy_timeout; SIGINT/SIGTERM cancel the run.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	// After the first signal, restore default handling so a second one kills.
	context.AfterFunc(ctx, cancel)
	if err := store.ApplyMigrations(ctx); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}

	log.Printf("applied database migrations for %s", cfg.DBPath)
	return nil
}

func newAuthService(store *db.Store, cfg config.Config) *services.AuthService {
	// The idle bound lives on the store, so Authenticate and every in-
	// transaction session guard read the one value.
	store.SetSessionIdleTTL(cfg.SessionIdleTTL)
	authService := services.NewAuthService(store, cfg.SessionTTL)
	authService.SetMaxSessionsPerAccount(cfg.MaxSessionsPerAccount)
	authService.SetMaxAccounts(cfg.MaxAccounts)
	authService.SetPasswordResetTOTPDelay(cfg.PasswordResetTOTPDelay)
	return authService
}

// warnReservedNamespaceAccounts logs how many self-hosted accounts hold a
// login in the reserved "managed:" namespace (registered before it was
// reserved). They can no longer sign in by password and block the bridge from
// provisioning that id. Only the count is logged, never a login. A failed
// count is skipped: the warning is advisory.
func warnReservedNamespaceAccounts(ctx context.Context, store *db.Store) {
	count, err := store.CountSelfHostedAccountsInManagedNamespace(ctx)
	if err != nil || count == 0 {
		return
	}
	logging.Warnf("warning: %d self-hosted account(s) hold a login in the reserved managed: namespace; they cannot sign in by password (sessions issued earlier stay valid until they expire) and block the managed bridge for those ids", count)
}

// endManagedSessions runs on every start, since the server cannot tell a
// restored database from its own. An error stops the start: the server must not
// listen with sessions it meant to end.
func endManagedSessions(ctx context.Context, store *db.Store) error {
	ended, err := store.EndManagedSessions(ctx)
	if err != nil {
		return fmt.Errorf("end managed sessions: %w", err)
	}
	log.Printf("ended %d managed session(s) from before this start", ended)
	return nil
}

func runServe(cfg config.Config) error {
	// Before the database opens: an unreadable certificate stops startup
	// without touching the volume.
	tlsConfig, err := cfg.TLSConfig()
	if err != nil {
		return fmt.Errorf("tls: %w", err)
	}
	store, err := db.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			logging.Errorf("close database: %v", closeErr)
		}
	}()

	readyCtx, readyCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer readyCancel()
	ready, err := store.SchemaReady(readyCtx)
	if err != nil {
		return fmt.Errorf("check schema readiness: %w", err)
	}
	if !ready {
		return fmt.Errorf("database schema is not initialized; run `ovumcy-sync-community migrate` first")
	}
	if err := checkFieldKeyStrength(readyCtx, store, cfg); err != nil {
		return err
	}
	signIn, err := openSignInKeys(readyCtx, store, cfg)
	if err != nil {
		return err
	}
	warnReservedNamespaceAccounts(readyCtx, store)
	// No deadline: a delete cut short rolls back, and every later start would
	// meet the same rows. The lock wait is bounded by busy_timeout, and until
	// the server listens a signal still ends the process at once.
	if err := endManagedSessions(context.Background(), store); err != nil {
		return err
	}

	authService := newAuthService(store, cfg) // codecov:ignore -- process wiring reached only by a full serve; newAuthService itself is covered by TestNewAuthServiceAppliesTheConfiguredSessionCap.
	authService.AttachOpaque(signIn)          // codecov:ignore -- process wiring reached only by a full serve, as above.
	syncService := services.NewSyncService(store, services.SyncOptions{
		MaxDevices:   cfg.MaxDevices,
		MaxBlobBytes: cfg.MaxBlobBytes,
	})
	managedBridgeService := services.NewManagedBridgeService(store, authService)

	var totpService *services.TOTPService
	if len(cfg.FieldEncryptionKey) > 0 {
		totpService = services.NewTOTPService(
			store,
			authService,
			cfg.FieldEncryptionKey,
			cfg.TOTPIssuer,
		)
		totpService.SetPreviousSecretKeys(cfg.FieldEncryptionKeyPrevious)
		authService.AttachTOTPChallengeIssuer(totpService)
		syncService.AttachTOTPCodeVerifier(totpService) // codecov:ignore -- process wiring with FIELD_ENCRYPTION_KEY set, reached only by a full serve; the same wiring is exercised by newTestServerWithOptions(enableTOTP) in internal/api.
	}

	server := newHTTPServer(cfg, api.NewServer(
		authService,
		syncService,
		managedBridgeService,
		totpService,
		api.ServerOptions{
			ManagedBridgeToken:   cfg.ManagedBridgeToken,
			LogClientIP:          cfg.LogClientIP,
			MetricsEnabled:       cfg.MetricsEnabled,
			MetricsBearerToken:   cfg.MetricsBearerToken,
			AllowedOrigins:       cfg.AllowedOrigins,
			AllowedHosts:         cfg.AllowedHosts,
			AuthRateLimitCount:   cfg.AuthRateLimitCount,
			AuthRateLimitWindow:  cfg.AuthRateLimitWindow,
			SyncRateLimitCount:   cfg.SyncRateLimitCount,  // codecov:ignore -- process wiring reached only by a full serve, once ListenAndServe is about to run; the values are covered by the config tests.
			SyncRateLimitWindow:  cfg.SyncRateLimitWindow, // codecov:ignore -- same seam as SyncRateLimitCount above.
			MaxBlobBytes:         cfg.MaxBlobBytes,
			ReadinessCheck:       store.CheckReady,
			TrustedProxyCIDRs:    cfg.TrustedProxyCIDRs,
			RegistrationDisabled: !cfg.RegistrationEnabled,                                       // codecov:ignore -- same seam as SyncRateLimitCount above; the gate is covered in internal/api and the value in the config tests.
			BlobSlotWait:         api.BlobSlotWaitFor(cfg.HTTPReadTimeout, cfg.HTTPWriteTimeout), // codecov:ignore -- same seam as SyncRateLimitCount above; the derivation is covered in internal/api.
			HSTSMaxAge:           cfg.HSTSMaxAge,                                                 // codecov:ignore -- same seam as SyncRateLimitCount above; the header is covered in internal/api and the value in the config tests.
		},
	))
	server.TLSConfig = tlsConfig

	// codecov:ignore:start -- process wiring reached only once ListenAndServe is
	// about to run. runServe's tested error paths (run_test.go) all return
	// before this point, and driving past it needs a real listener plus a
	// process signal to unwind it, which is not a black-box test. The behaviour
	// these lines wire up is covered directly instead:
	// lapsed_account_sweep_loop_test.go exercises the loop against every run
	// outcome, including the context-cancellation this shutdown path triggers.

	// backgroundCtx bounds the in-process sweep to the server's own lifetime:
	// the same signal that stops accepting requests stops the purge loop, so a
	// terminating container never leaves a delete transaction half-running.
	backgroundCtx, stopBackground := context.WithCancel(context.Background())
	defer stopBackground()

	// ListenAndServe returns as soon as Shutdown starts, while in-flight
	// handlers still run; the deferred store.Close must wait for them, or a
	// password change caught mid-way commits its hash and keeps the sessions
	// it was about to revoke. drained closes once Shutdown has returned and
	// the sweep loops have stopped.
	drained := make(chan struct{})
	var background sync.WaitGroup
	go func() {
		<-shutdownSignal()
		stopBackground()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			logging.Warnf("shutdown: in-flight requests not drained: %v", err)
		}
		background.Wait()
		close(drained)
	}()

	background.Add(3)
	go func() {
		defer background.Done()
		runInactiveAccountSweepLoop(
			backgroundCtx,
			services.NewInactiveAccountSweepService(store, cfg.InactiveAccountRetention),
			inactiveAccountSweepInterval(cfg.InactiveAccountRetention),
		)
	}()
	go func() {
		defer background.Done()
		runLapsedAccountSweepLoop(
			backgroundCtx,
			services.NewLapsedAccountSweepService(store, cfg.LapsedAccountGracePeriod).
				WithMaxDeletesPerRun(cfg.LapsedAccountSweepMaxDeletes),
			cfg.LapsedAccountSweepInterval,
			services.LapsedAccountSweepPageSize(cfg.LapsedAccountSweepLimit),
		)
	}()
	go func() {
		defer background.Done()
		runExpiredRowsSweepLoop(
			backgroundCtx,
			services.NewExpiredRowsSweepService(store),
			cfg.ExpiredRowsSweepInterval,
			cfg.ExpiredRowsSweepLimit,
		)
	}()

	listener, err := listenCapped(cfg.BindAddr, maxOpenConnections)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	var serveErr error
	if tlsConfig != nil {
		log.Printf("ovumcy-sync-community listening on %s (TLS)", cfg.BindAddr)
		// The certificate is already in server.TLSConfig.
		serveErr = server.ServeTLS(listener, "", "")
	} else {
		log.Printf("ovumcy-sync-community listening on %s", cfg.BindAddr)
		serveErr = server.Serve(listener)
	}
	if serveErr != nil && serveErr != http.ErrServerClosed {
		return fmt.Errorf("serve: %w", serveErr)
	}
	<-drained
	// codecov:ignore:end

	return nil
}

// lapsedAccountSweeper is the narrow surface runLapsedAccountSweepLoop needs,
// satisfied by *services.LapsedAccountSweepService. Consumer-side so the loop
// can be tested against every run outcome without a database.
type lapsedAccountSweeper interface {
	Run(ctx context.Context, limit int, dryRun bool) (services.LapsedAccountSweepResult, error)
}

// runLapsedAccountSweepLoop erases accounts whose entitlement-lapse grace
// period has elapsed, on an interval, inside the server process.
//
// It exists because the retention promise had no enforcer. The managed side
// signals a lapse, this server records it and starts the clock — and then
// nothing happens unless an operator remembered to schedule the
// purge-lapsed-accounts subcommand. A stated retention window that nobody
// executes is worse than none: the data is kept indefinitely while the docs
// say otherwise.
//
// The loop decides only WHEN to purge, never WHOM: eligibility stays entirely
// inside services.LapsedAccountSweepService.Run and the in-transaction
// re-check beneath it, which is the same path the subcommand drives. Both
// triggers are therefore idempotent and safe to run together — an operator
// with an existing cron loses nothing.
//
// The first run happens firstSweepDelay after boot, not at startup: a
// crash-loop must not turn into a purge-loop.
//
// A non-positive interval disables the loop entirely, leaving the subcommand
// as the only trigger. That is the rollback lever: it takes effect on restart,
// without shipping a new image.
//
// Unlike the managed peer's lapse-signal sweep, there is no alerting monitor
// here and deliberately so. That sweep depends on reaching another server, so
// silence is ambiguous and needs escalation; this one deletes local rows, so a
// failure is a plain storage error that belongs in the log and nowhere else.
func runLapsedAccountSweepLoop(
	ctx context.Context,
	sweeper lapsedAccountSweeper,
	interval time.Duration,
	limit int,
) {
	if sweeper == nil || interval <= 0 {
		log.Print("lapsed-account sweep: in-process sweep disabled; schedule the purge-lapsed-accounts command instead")
		return
	}

	next := time.NewTimer(firstSweepDelay(interval))
	defer next.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-next.C:
			var result services.LapsedAccountSweepResult
			var err error
			recoverSweepPanic("lapsed-account sweep", func() {
				result, err = sweeper.Run(ctx, limit, false)
			})
			// A run can both delete and fail partway, so report the counts
			// before the error rather than instead of it. Account ids only —
			// never any other field (see SECURITY.md).
			if result.Deleted > 0 {
				log.Printf(
					"lapsed-account sweep examined %d accounts, deleted %d",
					result.Examined, result.Deleted,
				)
				for _, accountID := range result.DeletedAccountIDs {
					log.Printf("lapsed-account sweep deleted account_id=%s", accountID)
				}
			}
			if result.Capped {
				logging.Warnf(
					"lapsed-account sweep stopped at the per-run delete cap (%d deleted); the rest waits for the next run",
					result.Deleted,
				)
			}
			if err != nil {
				logSweepError(ctx, "lapsed-account sweep", err)
			}
			next.Reset(interval)
		}
	}
}

// recoverSweepPanic runs one sweep pass and turns a panic into a log entry, so
// a fault in a pass cannot end the background goroutine and leave the server
// running with retention silently stopped. The entry carries the panic's type
// only, never its value, and the loop schedules its next pass as usual.
func recoverSweepPanic(name string, run func()) {
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("sweep pass panicked; the loop continues",
				"sweep", name,
				"panic_type", fmt.Sprintf("%T", rec),
				"stack", string(debug.Stack()),
			)
		}
	}()
	run()
}

// maxFirstSweepDelay caps how long a sweep loop waits after boot. Waiting a
// full interval meant a server restarted more often than its interval (a daily
// deploy under the 24h default) never swept at all; ten minutes still keeps a
// crash-looping process from sweeping on every start.
const maxFirstSweepDelay = 10 * time.Minute

func firstSweepDelay(interval time.Duration) time.Duration {
	return min(interval, maxFirstSweepDelay)
}

// inactiveAccountSweeper is the narrow surface runInactiveAccountSweepLoop
// needs, satisfied by *services.InactiveAccountSweepService.
type inactiveAccountSweeper interface {
	Run(ctx context.Context, limit int) (services.InactiveAccountSweepResult, error)
}

// inactiveAccountSweepInterval paces the inactive-account sweep: daily while
// INACTIVE_ACCOUNT_RETENTION is set (the retention is at least 30 days, so a
// day is well inside it), off otherwise. Unsetting the retention is the
// rollback lever, effective on restart.
func inactiveAccountSweepInterval(retention time.Duration) time.Duration {
	if retention <= 0 {
		return 0
	}
	return 24 * time.Hour
}

// runInactiveAccountSweepLoop erases self-hosted accounts unused for
// INACTIVE_ACCOUNT_RETENTION, on an interval, inside the server process. Like
// the lapsed-account loop it decides only WHEN to sweep; WHOM is the store's
// predicate, re-checked inside each erase transaction. The first run waits
// firstSweepDelay after boot; a non-positive interval disables the loop.
func runInactiveAccountSweepLoop(ctx context.Context, sweeper inactiveAccountSweeper, interval time.Duration) {
	if sweeper == nil || interval <= 0 {
		log.Print("inactive-account sweep: off (INACTIVE_ACCOUNT_RETENTION unset)")
		return
	}

	next := time.NewTimer(firstSweepDelay(interval))
	defer next.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-next.C:
			var result services.InactiveAccountSweepResult
			var err error
			recoverSweepPanic("inactive-account sweep", func() {
				result, err = sweeper.Run(ctx, 0)
			})
			if result.DormancyCredited {
				log.Print("inactive-account sweep: no sweep ran for over 72h (or this is the first run); restarted the inactivity count of every self-hosted account, erased nothing")
			}
			// Counts and account ids only — never any other field.
			if result.Deleted > 0 {
				log.Printf(
					"inactive-account sweep examined %d accounts, deleted %d",
					result.Examined, result.Deleted,
				)
				for _, accountID := range result.DeletedAccountIDs {
					log.Printf("inactive-account sweep deleted account_id=%s", accountID)
				}
			}
			for _, accountID := range result.SkippedAccountIDs {
				slog.Warn("inactive-account sweep could not erase an account; skipped until the next run", "account_id", accountID)
			}
			if err != nil {
				logSweepError(ctx, "inactive-account sweep", err)
			}
			next.Reset(interval)
		}
	}
}

// expiredRowsSweeper is the narrow surface runExpiredRowsSweepLoop needs,
// satisfied by *services.ExpiredRowsSweepService. Consumer-side so the loop
// can be tested against every run outcome without a database.
type expiredRowsSweeper interface {
	Run(ctx context.Context, limit int) (services.ExpiredRowsSweepResult, error)
}

// runExpiredRowsSweepLoop deletes expired sessions, password-reset tokens,
// and TOTP challenges on an interval, inside the server process.
//
// Every read path already enforces expiry at use time, so these rows are
// unreadable the moment they expire — but nothing deleted them, and they
// were the only tables left growing without bound (sessions physically go
// away only on posture changes and logout). The loop decides only WHEN to
// sweep; WHAT qualifies is the expiry predicate inside the delete statements
// themselves, and since expiry is monotonic there is no race with valid use
// by construction.
//
// The first run happens firstSweepDelay after boot, not at startup — same
// crash-loop reasoning as the lapsed-account sweep. A non-positive interval
// disables the loop entirely; that is the rollback lever, effective on
// restart with no new image.
func runExpiredRowsSweepLoop(
	ctx context.Context,
	sweeper expiredRowsSweeper,
	interval time.Duration,
	limit int,
) {
	if sweeper == nil || interval <= 0 {
		log.Print("expired-rows sweep: in-process sweep disabled")
		return
	}

	next := time.NewTimer(firstSweepDelay(interval))
	defer next.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-next.C:
			var result services.ExpiredRowsSweepResult
			var err error
			recoverSweepPanic("expired-rows sweep", func() {
				result, err = sweeper.Run(ctx, limit)
			})
			// A run can both delete and fail partway, so report the counts
			// before the error rather than instead of it. Counts only —
			// never row contents (see SECURITY.md).
			if result.Total() > 0 {
				log.Printf(
					"expired-rows sweep deleted %d sessions, %d password reset tokens, %d totp challenges, %d revoke tombstones, %d used sign-in tickets",
					result.Sessions, result.ResetTokens, result.TOTPChallenges, result.RevokeTombstones, result.UsedTickets,
				)
			}
			if err != nil {
				logSweepError(ctx, "expired-rows sweep", err)
			}
			next.Reset(interval)
		}
	}
}
