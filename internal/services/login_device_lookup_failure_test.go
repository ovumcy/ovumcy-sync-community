package services

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestDeviceLoginSurfacesADeviceLookupFailure: when the device lookup on the
// device login path fails for a reason other than "not attached", the store
// error is returned, never mapped to invalid credentials, and no session is
// issued.
func TestDeviceLoginSurfacesADeviceLookupFailure(t *testing.T) {
	store, dbPath := openFileBackedTestStore(t)
	auth := NewAuthService(store, time.Hour)
	ctx := context.Background()
	const password = "correct horse battery staple"
	if _, err := auth.Register(ctx, "lookup-failure@example.com", password); err != nil {
		t.Fatalf("register: %v", err)
	}
	dropTable(t, dbPath, "devices")

	result, err := auth.LoginFromDevice(ctx, "lookup-failure@example.com", password, "owner-device-0001")
	if err == nil {
		t.Fatal("expected the device lookup failure to surface, got nil")
	}
	if errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected the raw store error, got invalid credentials")
	}
	if result.SessionToken != "" {
		t.Fatal("expected no session on a failed device lookup")
	}
}
