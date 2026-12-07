package services

import (
	"context"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// AttachDevice attaches a device with no session binding. Production attaches
// only through AttachDeviceForSession, which binds the calling session in the
// same transaction; this unbound variant stays in test builds only, as a seed
// helper, so an exported writer without the session guard never ships.
func (s *SyncService) AttachDevice(
	ctx context.Context,
	accountID string,
	deviceID string,
	deviceLabel string,
) (models.Device, error) {
	device, err := s.newDeviceRow(accountID, deviceID, deviceLabel)
	if err != nil {
		return models.Device{}, err
	}
	// Atomic ceiling in the repository, same as the session-bound attach.
	return mapAttachError(s.store.UpsertDevice(ctx, device, s.maxDevices))
}
