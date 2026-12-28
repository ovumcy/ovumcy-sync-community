package services

import (
	"context"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// AttachDevice seeds a device that no session is bound to: it attaches through
// a throwaway session, as every attach needs one, and deletes that session.
func (s *SyncService) AttachDevice(
	ctx context.Context,
	accountID string,
	deviceID string,
	deviceLabel string,
) (models.Device, error) {
	now := time.Now().UTC()
	tokenHash := security.HashToken("seed:" + accountID + ":" + deviceID)
	if _, err := s.store.CreateSession(ctx, models.Session{
		ID:         tokenHash,
		AccountID:  accountID,
		TokenHash:  tokenHash,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(time.Hour),
	}); err != nil {
		return models.Device{}, err
	}
	device, attachErr := s.AttachDeviceForSession(ctx, accountID, tokenHash, deviceID, deviceLabel)
	if _, err := s.store.DeleteSessionByTokenHash(ctx, tokenHash); err != nil {
		return models.Device{}, err
	}
	return device, attachErr
}
