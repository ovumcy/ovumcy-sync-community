package main

import (
	"context"
	"database/sql"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

const hostedAccountID = "hostedacct0001"

type seededSessions struct {
	managed, selfHosted services.AuthResult
}

func openMigrated(t *testing.T, dbPath string) (*db.Store, *services.AuthService) {
	t.Helper()
	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.ApplyMigrations(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return store, services.NewAuthService(store, time.Hour)
}

func mintHostedSession(t *testing.T, store *db.Store, auth *services.AuthService) services.AuthResult {
	t.Helper()
	authorizedAt := time.Now().UTC()
	minted, err := services.NewManagedBridgeService(store, auth).
		CreateManagedSessionAuthorizedAt(context.Background(), hostedAccountID, &authorizedAt)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	return minted
}

func seedSessions(t *testing.T, store *db.Store, auth *services.AuthService) seededSessions {
	t.Helper()
	registered, err := auth.Register(context.Background(), "owner@example.com", "Vivid-Lantern-48-Orchard")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	return seededSessions{managed: mintHostedSession(t, store, auth), selfHosted: registered}
}

func signedIn(auth *services.AuthService, session services.AuthResult) bool {
	_, err := auth.Authenticate(context.Background(), session.SessionToken)
	return err == nil
}

func TestEveryStartEndsManagedSessionsAndLogsTheirNumberOnly(t *testing.T) {
	store, auth := openMigrated(t, ":memory:")
	sessions := seedSessions(t, store, auth)
	logs := captureLog(t)

	for _, want := range []string{"ended 1 managed session(s)", "ended 0 managed session(s)", "ended 1 managed session(s)"} {
		logs.Reset()
		if err := endManagedSessions(context.Background(), store); err != nil {
			t.Fatalf("end managed sessions: %v", err)
		}
		out := logs.String()
		if !strings.Contains(out, want) || strings.Count(out, "\n") != 1 {
			t.Fatalf("log %q, want one line with %q", out, want)
		}
		for _, secret := range []string{hostedAccountID, sessions.selfHosted.AccountID, "owner@example.com", sessions.managed.SessionToken, sessions.selfHosted.SessionToken} {
			if strings.Contains(out, secret) {
				t.Fatalf("the log names an account, a login or a token: %q", out)
			}
		}
		if signedIn(auth, sessions.managed) || !signedIn(auth, sessions.selfHosted) {
			t.Fatal("want the managed session ended and the self-hosted one kept")
		}
		if strings.HasPrefix(want, "ended 0") {
			sessions.managed = mintHostedSession(t, store, auth)
		}
	}
}

// The address is taken, so a serve that went past the failed step would stop
// with a listen error instead of running on.
func TestServeStopsWhenManagedSessionsCannotBeEnded(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = taken.Close() })
	dbPath := filepath.Join(t.TempDir(), "community.sqlite")
	t.Setenv("DB_PATH", dbPath)
	t.Setenv("BIND_ADDR", taken.Addr().String())
	store, auth := openMigrated(t, dbPath)
	sessions := seedSessions(t, store, auth)

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if _, err := raw.Exec(`CREATE TRIGGER fault BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatalf("install fault: %v", err)
	}

	err = run([]string{"serve"})
	if err == nil || !strings.Contains(err.Error(), "end managed sessions") || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("got %v, want the failed step to stop the start", err)
	}
	if !signedIn(auth, sessions.managed) || !signedIn(auth, sessions.selfHosted) {
		t.Fatal("the failed step ended a session")
	}
}

func TestOtherCommandsEndNoSession(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "community.sqlite")
	t.Setenv("DB_PATH", dbPath)
	store, auth := openMigrated(t, dbPath)
	sessions := seedSessions(t, store, auth)

	for _, command := range []string{"migrate", "purge-lapsed-accounts"} {
		if err := run([]string{command}); err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		if !signedIn(auth, sessions.managed) || !signedIn(auth, sessions.selfHosted) {
			t.Fatalf("%s ended a session", command)
		}
	}
}
