package services

import (
	"context"
	"testing"
	"time"
)

// A mint whose stored-fingerprint read fails issues no session: a session
// committed before that read would be live with nobody holding its token, and
// the retry would count it against maxSessions.
func TestManagedMintThatCannotReadThePackageIssuesNoSession(t *testing.T) {
	store, dbPath := openFileBackedTestStore(t)
	bridgeService := NewManagedBridgeService(store, NewAuthService(store, 24*time.Hour))
	ctx := context.Background()
	const accountID = "managedmintread01"

	if _, err := bridgeService.CreateManagedSession(ctx, accountID); err != nil {
		t.Fatalf("first mint: %v", err)
	}
	before := countSessions(t, dbPath, accountID)
	dropTable(t, dbPath, "recovery_key_packages")

	if _, err := bridgeService.CreateManagedSession(ctx, accountID); err == nil {
		t.Fatal("expected the mint to fail when the package read fails")
	}
	if after := countSessions(t, dbPath, accountID); after != before {
		t.Fatalf("a failed mint left a session: %d sessions before, %d after", before, after)
	}
}
