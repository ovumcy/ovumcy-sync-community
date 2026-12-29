package services

import (
	"context"
	"errors"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
)

var ErrInvalidRegistryQuery = errors.New("invalid_registry_query")
var ErrDeliveryNotFound = errors.New("delivery_not_found")

// registryPageBytes bounds the entry bodies of one registry read. An entry is
// smaller than a page, so the first entry never exceeds it.
const registryPageBytes = 1 << 20

// RegistryEntries returns the account's signed registry entries from fromSeq
// on, at most one page of them, with the name of the newest stored entry. An
// account without a registry gets an empty page, not an error.
func (s *SyncService) RegistryEntries(ctx context.Context, accountID string, fromSeq int64) (models.RegistryPage, error) {
	if fromSeq < 0 {
		return models.RegistryPage{}, ErrInvalidRegistryQuery
	}
	return s.store.ListRegistryEntries(ctx, accountID, fromSeq, registryPageBytes)
}

// headerLogPageRecords bounds one header log read: half of a full log.
const headerLogPageRecords = 512

// HeaderLog returns the header records of the account's backups from
// fromCounter on, at most one page of them, with the newest record's counter.
// An account without any gets an empty page, not an error.
func (s *SyncService) HeaderLog(ctx context.Context, accountID string, fromCounter int64) (models.HeaderLogPage, error) {
	if fromCounter < 0 {
		return models.HeaderLogPage{}, ErrInvalidRegistryQuery
	}
	return s.store.ListBackupHeaders(ctx, accountID, fromCounter, headerLogPageRecords)
}

// EpochDelivery returns the epoch key sealed to one device of the account. Any
// session of the account may read it: sessions are not tied to a signed device,
// and only that device's private key opens the delivery.
func (s *SyncService) EpochDelivery(ctx context.Context, accountID, deviceID string) (models.EpochDelivery, error) {
	if !registry.IsDeviceID(deviceID) {
		return models.EpochDelivery{}, ErrInvalidRegistryQuery
	}
	delivery, err := s.store.GetEpochDelivery(ctx, accountID, deviceID)
	if errors.Is(err, db.ErrNotFound) {
		return models.EpochDelivery{}, ErrDeliveryNotFound
	}
	return delivery, err
}

// RecoveryPackageV2 returns the epoch key sealed to the account's recovery key.
func (s *SyncService) RecoveryPackageV2(ctx context.Context, accountID string) (models.RecoveryPackageV2, error) {
	recoveryPackage, err := s.store.GetRecoveryPackageV2(ctx, accountID)
	if errors.Is(err, db.ErrNotFound) {
		return models.RecoveryPackageV2{}, ErrRecoveryPackageNotFound
	}
	return recoveryPackage, err
}
