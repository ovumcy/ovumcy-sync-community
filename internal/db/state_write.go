package db

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

var (
	// ErrRegistryExists refuses a protocol 1 write on an account whose devices
	// sign a registry: it would replace state no signature covers.
	ErrRegistryExists = errors.New("registry_exists")
	// ErrStartOverRequired refuses a first registry entry that would be stored
	// beside a protocol 1 backup or package. Only a start-over replaces those.
	ErrStartOverRequired = errors.New("start_over_required")
	// ErrRecoveryPackageConflict refuses the replacement of a recovery package
	// that is not the stored one.
	ErrRecoveryPackageConflict = errors.New("recovery_package_conflict")
)

// StateHead names the state a write replaces. RegistryHashHex is empty and
// NewestBody nil without a registry; BlobGeneration is 0 and BlobChecksumHex
// empty without a blob; RecoveryPackageBody is nil without a protocol 2 package.
type StateHead struct {
	RegistryHashHex      string
	NewestBody           []byte
	BlobGeneration       int64
	BlobChecksumHex      string
	RecoveryPackageBody  []byte
	HasRecoveryPackageV1 bool
	// ExpectedEntry is the entry the managed service remembers while the chain
	// lacks it; nil otherwise and on every self-hosted account.
	ExpectedEntry *models.RegistryHead
	// BridgeStateWrites is models.Account's, read with the rest of the head.
	BridgeStateWrites bool
}

const stateHeadSQL = `
SELECT
  COALESCE((SELECT entry_hash FROM device_registry_entries WHERE account_id = ?1 ORDER BY seq DESC LIMIT 1), ''),
  (SELECT body FROM device_registry_entries WHERE account_id = ?1 ORDER BY seq DESC LIMIT 1),
  COALESCE((SELECT generation FROM encrypted_blobs WHERE account_id = ?1), 0),
  COALESCE((SELECT checksum_sha256 FROM encrypted_blobs WHERE account_id = ?1), ''),
  (SELECT body FROM recovery_packages_v2 WHERE account_id = ?1),
  EXISTS (SELECT 1 FROM recovery_key_packages WHERE account_id = ?1),
  (SELECT seq FROM managed_expected_entries WHERE account_id = ?1),
  (SELECT entry_hash FROM managed_expected_entries WHERE account_id = ?1),
  EXISTS (SELECT 1 FROM accounts WHERE id = ?1 AND bridge_state_writes)`

// ReadStateHead reads the account's state head. Outside a transaction it is
// advisory: WriteState reads it again before it writes.
func (s *Store) ReadStateHead(ctx context.Context, accountID string) (StateHead, error) {
	return readStateHead(ctx, s.db, accountID)
}

func readStateHead(ctx context.Context, querier rowQueryer, accountID string) (StateHead, error) {
	var head StateHead
	var expectedSeq sql.NullInt64
	var expectedHash sql.NullString
	if err := querier.QueryRowContext(ctx, stateHeadSQL, accountID).Scan(
		&head.RegistryHashHex, &head.NewestBody, &head.BlobGeneration, &head.BlobChecksumHex,
		&head.RecoveryPackageBody, &head.HasRecoveryPackageV1, &expectedSeq, &expectedHash, &head.BridgeStateWrites); err != nil {
		return StateHead{}, fmt.Errorf("read state head: %w", err)
	}
	if expectedSeq.Valid {
		head.ExpectedEntry = &models.RegistryHead{Seq: expectedSeq.Int64, EntryHashHex: expectedHash.String}
	}
	return head, nil
}

// StateWrite is one change of an account's protocol 2 state. The caller has
// judged every object in it with the registry package against the head named by
// the two expected values.
type StateWrite struct {
	AccountID string
	// StartOver replaces the whole stored state, a protocol 1 backup and
	// package included.
	StartOver               bool
	ExpectedRegistryHashHex string
	ExpectedGeneration      int64
	// ExpectedChecksumHex names the backup that the write replaces, empty for
	// none. An append without a blob replaces none (NamesStoredBlob).
	ExpectedChecksumHex string
	// Entries is empty only in a write that replaces the recovery package alone.
	Entries []models.RegistryEntry
	// ReplacedPackageBody is the package such a write was signed to replace.
	ReplacedPackageBody []byte
	// Newest names the newest entry after the write.
	Newest models.RegistryHead
	// Epoch is the newest entry's.
	Epoch int64
	// RecoveryKeyID names the newest entry's recovery key.
	RecoveryKeyID     string
	Deliveries        []models.EpochDelivery
	RecoveryPackage   *models.RecoveryPackageV2
	Blob              *models.EncryptedBlob
	GenerationCeiling int64
}

// Follows reports whether the write was made for head: ErrRegistryConflict or
// ErrStaleGeneration when another write came first, ErrStartOverRequired when
// a first entry meets protocol 1 state. Entries are judged separately
// (BringsExpectedEntry), since they are parsed only once the head is right.
func (w StateWrite) Follows(head StateHead) error {
	switch {
	case head.RegistryHashHex != w.ExpectedRegistryHashHex:
		return ErrRegistryConflict
	case !w.StartOver && head.RegistryHashHex == "" && (head.BlobGeneration != 0 || head.HasRecoveryPackageV1):
		return ErrStartOverRequired
	case head.BlobGeneration != w.ExpectedGeneration:
		return ErrStaleGeneration
	}
	return nil
}

// NamesStoredBlob reports ErrStaleGeneration for a write that would replace
// another backup than the one it names: one with a blob, and any start-over,
// which deletes the stored one. The generation alone does not tell them apart:
// after a restore of the database a second backup can carry a number that was
// used before.
func (w StateWrite) NamesStoredBlob(head StateHead) error {
	if (w.Blob != nil || w.StartOver) && head.BlobChecksumHex != w.ExpectedChecksumHex {
		return ErrStaleGeneration
	}
	return nil
}

// ReplacesStoredPackage reports ErrRecoveryPackageConflict for a write without
// an entry whose signature names another package than the stored one, or none.
// Only that comparison keeps a copy of an earlier request from putting an
// earlier package back.
func (w StateWrite) ReplacesStoredPackage(head StateHead) error {
	if len(w.Entries) == 0 && (len(w.ReplacedPackageBody) == 0 || !bytes.Equal(head.RecoveryPackageBody, w.ReplacedPackageBody)) {
		return ErrRecoveryPackageConflict
	}
	return nil
}

// BringsExpectedEntry reports ErrNamedEntryMissing for an append after which the
// chain would still lack the entry the managed service remembers. A start-over
// without that entry is a matter of permission (permitOperation).
func (w StateWrite) BringsExpectedEntry(head StateHead) error {
	if head.ExpectedEntry == nil || w.StartOver || w.returnsExpectedEntry(head) {
		return nil
	}
	return ErrNamedEntryMissing
}

// StateGuard is what a state write re-checks in its transaction: the caller's
// session, and with StepUp the password and TOTP state its credentials were
// judged under. A managed account has neither; its write spends the permission
// of PermissionHash instead when it needs one.
type StateGuard struct {
	SessionTokenHash    string
	StepUp              bool
	VerifiedHash        string
	VerifiedTOTPEnabled bool
	Managed             bool
	PermissionHash      string
}

// WriteState stores the whole write in one transaction or nothing of it. The
// transaction holds the write lock from its begin, so of two writes made for
// the same head the second finds another head and is refused.
func (s *Store) WriteState(ctx context.Context, write StateWrite, guard StateGuard) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin state write: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := s.admitStateWrite(ctx, tx, write, guard); err != nil {
		return err
	}

	predecessor, generation := write.ExpectedRegistryHashHex, write.ExpectedGeneration
	if write.StartOver {
		if err := deleteSyncState(ctx, tx, write.AccountID); err != nil {
			return err
		}
		predecessor, generation = "", 0
	}
	if err := appendRegistryEntries(ctx, tx, write.AccountID, predecessor, write.Entries); err != nil {
		return err
	}
	cleared, err := clearDeviceLabels(ctx, tx, write.AccountID)
	if err != nil {
		return err
	}
	if err := storeEpochDeliveries(ctx, tx, write.AccountID, write.Epoch, write.Deliveries); err != nil {
		return err
	}
	if write.RecoveryPackage != nil {
		if err := storeRecoveryPackageV2(ctx, tx, write.AccountID, *write.RecoveryPackage); err != nil {
			return err
		}
	}
	if write.Blob != nil {
		if err := writeListedBlob(ctx, tx, write.GenerationCeiling, *write.Blob, &generation); err != nil {
			return err
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit state write: %w", err) // codecov:ignore -- COMMIT on a transaction whose statements all succeeded needs a fake driver, the same deviation documented for DeleteManagedAccount's COMMIT branch in fault_injection_test.go.
	}
	if write.StartOver || cleared {
		s.CheckpointAfterErase(ctx)
	}
	return nil
}

// admitStateWrite runs a state write's checks inside its transaction and, on a
// managed account, spends its permission and settles the outstanding entry.
func (s *Store) admitStateWrite(ctx context.Context, tx *sql.Tx, write StateWrite, guard StateGuard) error {
	var err error
	if guard.StepUp {
		err = requireStepUpState(ctx, tx, s.liveWindow(), write.AccountID, guard.VerifiedHash, guard.VerifiedTOTPEnabled, guard.SessionTokenHash)
	} else {
		err = requireLiveSession(ctx, tx, s.liveWindow(), write.AccountID, guard.SessionTokenHash)
	}
	if err != nil {
		return err
	}
	head, err := readStateHead(ctx, tx, write.AccountID)
	if err != nil {
		return err
	}
	if err := write.Follows(head); err != nil {
		return err
	}
	if err := write.NamesStoredBlob(head); err != nil {
		return err
	}
	if err := write.BringsExpectedEntry(head); err != nil {
		return err
	}
	if err := write.ReplacesStoredPackage(head); err != nil {
		return err
	}
	if !guard.Managed {
		return nil
	}
	if !head.BridgeStateWrites {
		return ErrStateWritesClosed
	}
	if err := s.permitManagedWrite(ctx, tx, write, head, guard.PermissionHash); err != nil {
		return err
	}
	return settleExpectedEntry(ctx, tx, write, head)
}

// deleteSyncState clears the account's registry state, its blob and its
// protocol 1 recovery package.
func deleteSyncState(ctx context.Context, tx *sql.Tx, accountID string) error {
	if err := deleteRegistryState(ctx, tx, accountID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM encrypted_blobs WHERE account_id = ?`, accountID); err != nil {
		return fmt.Errorf("delete replaced blob: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_key_packages WHERE account_id = ?`, accountID); err != nil {
		return fmt.Errorf("delete replaced recovery key package: %w", err)
	}
	return nil
}

// HasRegistry reports whether the account's devices sign a registry, one that
// the managed service remembers and this database lost included. Advisory: a
// write that depends on it re-checks in its transaction (requireNoRegistry).
func (s *Store) HasRegistry(ctx context.Context, accountID string) (bool, error) {
	return hasRegistry(ctx, s.db, accountID)
}

func hasRegistry(ctx context.Context, querier rowQueryer, accountID string) (bool, error) {
	var listed bool
	if err := querier.QueryRowContext(ctx, `
SELECT EXISTS (SELECT 1 FROM device_registry_entries WHERE account_id = ?1)
    OR EXISTS (SELECT 1 FROM managed_expected_entries WHERE account_id = ?1)`, accountID).Scan(&listed); err != nil {
		return false, fmt.Errorf("registry lookup: %w", err)
	}
	return listed, nil
}

// requireNoRegistry holds a protocol 1 recovery-package write to an account
// without a registry.
func requireNoRegistry(ctx context.Context, tx *sql.Tx, accountID string) error {
	listed, err := hasRegistry(ctx, tx, accountID)
	if err != nil {
		return err
	}
	if listed {
		return ErrRegistryExists
	}
	return nil
}

// requireStoredChecksum holds a blob write to the backup it names, empty for
// none; any other stored one is ErrStaleGeneration.
func requireStoredChecksum(ctx context.Context, tx *sql.Tx, accountID, expectedChecksumHex string) error {
	var stored string
	err := tx.QueryRowContext(ctx, `SELECT checksum_sha256 FROM encrypted_blobs WHERE account_id = ?`, accountID).Scan(&stored)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("stored blob checksum lookup: %w", err)
	}
	if stored != expectedChecksumHex {
		return ErrStaleGeneration
	}
	return nil
}

// newestRegistryHash returns the newest entry's hash, empty without a registry.
func newestRegistryHash(ctx context.Context, querier rowQueryer, accountID string) (string, error) {
	var hash string
	err := querier.QueryRowContext(ctx,
		`SELECT entry_hash FROM device_registry_entries WHERE account_id = ? ORDER BY seq DESC LIMIT 1`, accountID).Scan(&hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("newest registry entry lookup: %w", err)
	}
	return hash, nil
}
