package services

import (
	"context"
	"time"
)

// CreateManagedSession mints authorized at the service clock's now, the shape
// every current caller sends. A test of the instant itself calls
// CreateManagedSessionAuthorizedAt directly.
func (s *ManagedBridgeService) CreateManagedSession(ctx context.Context, accountID string) (AuthResult, error) {
	authorizedAt := s.now().UTC()
	return s.CreateManagedSessionAuthorizedAt(ctx, accountID, &authorizedAt)
}

// CreateSessionForUnlapsedManagedAccount mints with no authorization instant,
// reaching the store's lapse gate without the bridge's instant check.
func (s *AuthService) CreateSessionForUnlapsedManagedAccount(ctx context.Context, accountID string) (AuthResult, error) {
	session, err := s.createSessionForUnlapsedManagedAccount(ctx, ManagedMintInput{AccountID: accountID})
	return session.AuthResult, err
}

// RevokeManagedAccountSessions revokes stamped one second before the service
// clock's now, so a CreateManagedSession right after it is authorized later
// even on a coarse or frozen clock.
func (s *ManagedBridgeService) RevokeManagedAccountSessions(ctx context.Context, accountID string) error {
	asOf := s.now().UTC().Add(-time.Second)
	return s.RevokeManagedAccountSessionsAsOf(ctx, accountID, &asOf)
}
