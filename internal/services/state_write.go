package services

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/opaque"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

var (
	// ErrInvalidStateWrite: the request as a whole is not a state write (an
	// unknown operation, no entry and no replacement of the recovery package, a
	// missing expected value, or an epoch advance without everything it must
	// bring).
	ErrInvalidStateWrite     = errors.New("invalid_state_write")
	ErrInvalidRegistryEntry  = errors.New("invalid_registry_entry")
	ErrRegistryEntryTooLarge = errors.New("registry_entry_too_large")
	// ErrRegistryEntryUnsupported: an entry of a later format or protocol than
	// this server reads. Stored, it would shut out every device that reads no
	// more than the server does.
	ErrRegistryEntryUnsupported = errors.New("registry_entry_unsupported")
	// ErrRegistryLastPlaces: the chain is almost full, and a device may only
	// remove devices there.
	ErrRegistryLastPlaces = errors.New("registry_last_places")
	// ErrRegistryFull: the chain takes no further entry; only a start-over helps.
	ErrRegistryFull    = errors.New("registry_full")
	ErrInvalidDelivery = errors.New("invalid_delivery")
	// ErrBlobRegistryMismatch: the blob belongs to another scope or epoch than
	// the newest entry, or its author is not listed there.
	ErrBlobRegistryMismatch = errors.New("blob_registry_mismatch")
	ErrRegistryConflict     = errors.New("registry_conflict")
	// ErrStartOverRequired: a first entry would stand beside a protocol 1
	// backup or package.
	ErrStartOverRequired = errors.New("start_over_required")
	// ErrProtocol2Required refuses a protocol 1 write on an account whose
	// devices sign a registry.
	ErrProtocol2Required = errors.New("protocol_2_required")
	// ErrRecoveryPackageConflict: the stored recovery package is not the one
	// that the replacement names.
	ErrRecoveryPackageConflict = errors.New("recovery_package_conflict")
)

// The operations of a state write.
const (
	StateAppend    = "append"
	StateStartOver = "start_over"
)

// minProtocol2SchemaVersion is the lowest schema_version of a blob in the v5
// envelope.
const minProtocol2SchemaVersion = 6

// SignedObject is one signed object of protocol 2 as it travels.
type SignedObject = registry.Signed

// StateWriteInput is POST /sync/state's body. A nil ExpectedRegistryHashHex
// means that no registry is stored.
type StateWriteInput struct {
	Operation       string
	Entries         []SignedObject
	Deliveries      []SignedObject
	RecoveryPackage *SignedObject
	// PackageReplacement comes with a write that has no entry and only then.
	PackageReplacement      *PackageReplacement
	Blob                    *PutBlobInput
	ExpectedRegistryHashHex *string
	ExpectedGeneration      *int64
	// ExpectedChecksum names the backup that Blob replaces. It comes with a
	// Blob and only then.
	ExpectedChecksum ExpectedChecksum
	// Permission is a managed account's state permission token, ignored where
	// none is needed.
	Permission string
}

// PackageReplacement is the sender's signature over the recovery package it
// brings and the stored one, named by the SHA-256 of its body, that it replaces.
type PackageReplacement struct {
	ReplacesHex string
	SigHex      string
}

// ExpectedChecksum is a request's expected_checksum_sha256: the SHA-256 of the
// stored backup that a write replaces, nil for a sent null, which says that
// none is stored. Sent tells that null from an absent member.
type ExpectedChecksum struct {
	Sent      bool
	SHA256Hex *string
}

// UnmarshalJSON is called for a present member only, null included.
func (e *ExpectedChecksum) UnmarshalJSON(data []byte) error {
	*e = ExpectedChecksum{Sent: true}
	return json.Unmarshal(data, &e.SHA256Hex)
}

// fits reports whether the member was sent in the form that goes with the
// expected generation: null for 0, a lowercase checksum for any other.
func (e ExpectedChecksum) fits(generation *int64) bool {
	if !e.Sent || generation == nil {
		return false
	}
	if e.SHA256Hex == nil {
		return *generation == 0
	}
	return *generation != 0 && checksumPattern.MatchString(*e.SHA256Hex)
}

// hex returns the checksum, empty when no backup is named.
func (e ExpectedChecksum) hex() string {
	if e.SHA256Hex == nil {
		return ""
	}
	return *e.SHA256Hex
}

// NeedsStepUp reports whether the write asks for the account's password and
// code beside the device signatures: a start-over, and a change of the recovery
// phrase, which is the one entry that carries a co-signature. The transport
// charges the step-up bucket on the same verdict. A managed account, which has
// no password, brings a permission instead (WriteState).
func (input StateWriteInput) NeedsStepUp() bool {
	return input.Operation == StateStartOver || input.ChangesPhrase()
}

// ChangesPhrase reports whether an entry claims to change the recovery phrase.
func (input StateWriteInput) ChangesPhrase() bool {
	for _, entry := range input.Entries {
		if entry.Cosig != "" {
			return true
		}
	}
	return false
}

func (input StateWriteInput) checkShape() error {
	switch {
	case input.Operation != StateAppend && input.Operation != StateStartOver,
		(len(input.Entries) == 0 || input.PackageReplacement != nil) && !input.replacesPackageAlone(),
		input.ExpectedRegistryHashHex != nil && !checksumPattern.MatchString(*input.ExpectedRegistryHashHex),
		input.ExpectedGeneration == nil || *input.ExpectedGeneration < 0,
		input.Blob == nil && input.ExpectedChecksum.Sent,
		input.Blob != nil && !input.ExpectedChecksum.fits(input.ExpectedGeneration):
		return ErrInvalidStateWrite
	}
	return nil
}

// replacesPackageAlone reports whether the request has the one form without an
// entry: a recovery package with its replacement signature and nothing else.
func (input StateWriteInput) replacesPackageAlone() bool {
	return input.Operation == StateAppend && input.PackageReplacement != nil && input.RecoveryPackage != nil &&
		len(input.Entries) == 0 && len(input.Deliveries) == 0 && input.Blob == nil &&
		input.ExpectedRegistryHashHex != nil && checksumPattern.MatchString(input.PackageReplacement.ReplacesHex)
}

// WriteState changes an account's protocol 2 state in one transaction or not
// at all, and returns the newest entry and the stored generation. It checks
// every object against the registry entry it belongs to before anything is
// written; that is admission only, a device trusts its own verification.
//
// A write without an entry replaces the recovery package alone. It needs no
// step-up and no permission, because a listed device signs it over the stored
// package: a session without a device key can neither make one nor use a copy
// of an earlier one.
//
// A write that needs a step-up (NeedsStepUp) checks the password before it
// judges the objects and the code after, so a refused write spends no code
// step.
//
// A managed account has no password. It spends a permission from the bridge for
// the same two changes, in the write's own transaction, so a refused write
// spends none (ErrStatePermissionRequired). What brings back an entry that
// ovumcy-managed remembers and this server lost needs none, up to that entry,
// whichever operation carries it. Until ovumcy-managed says that it
// issues permissions the account is refused every write (ErrManagedStepUp): a
// registry that a stolen session stored there would shut its owner out for
// good.
func (s *SyncService) WriteState(
	ctx context.Context,
	account models.Account,
	stepUp StepUp,
	input StateWriteInput,
) (models.RegistryHead, int64, error) {
	managed := account.Mode == "managed"
	if managed && !account.BridgeStateWrites {
		return models.RegistryHead{}, 0, ErrManagedStepUp
	}
	if err := input.checkShape(); err != nil {
		return models.RegistryHead{}, 0, err
	}
	guard := db.StateGuard{
		SessionTokenHash: stepUp.SessionTokenHash,
		StepUp:           !managed && input.NeedsStepUp(),
		Managed:          managed,
		PermissionHash:   security.HashToken(input.Permission),
	}
	if guard.StepUp {
		var err error
		if account, err = verifyStepUp(ctx, s.store, account.ID, opaque.StateWrite, stepUp); err != nil {
			return models.RegistryHead{}, 0, err
		}
		guard.VerifiedHash = account.PasswordHash
		guard.VerifiedTOTPEnabled = account.TOTPEnabled
	}
	write, err := s.judgeStateWrite(ctx, account.ID, input)
	if err != nil {
		return models.RegistryHead{}, 0, stepUp.stateWriteError(err)
	}
	if guard.StepUp {
		if err := verifyStepUpCode(ctx, s.totpCodes, account, stepUp.TOTPCode); err != nil {
			return models.RegistryHead{}, 0, err
		}
	}
	if err := s.store.WriteState(ctx, write, guard); err != nil {
		return models.RegistryHead{}, 0, stepUp.stateWriteError(err)
	}

	generation := write.ExpectedGeneration
	if write.Blob != nil {
		generation = write.Blob.Generation
	}
	return write.Newest, generation, nil
}

// judgeStateWrite checks the whole request against the stored state and
// returns the rows to store. What it read may be old by the time of the write;
// the store then finds another head and refuses.
func (s *SyncService) judgeStateWrite(ctx context.Context, accountID string, input StateWriteInput) (db.StateWrite, error) {
	write := db.StateWrite{
		AccountID:           accountID,
		StartOver:           input.Operation == StateStartOver,
		ExpectedGeneration:  *input.ExpectedGeneration,
		ExpectedChecksumHex: input.ExpectedChecksum.hex(),
	}
	if input.ExpectedRegistryHashHex != nil {
		write.ExpectedRegistryHashHex = *input.ExpectedRegistryHashHex
	}
	head, err := s.store.ReadStateHead(ctx, accountID)
	if err != nil {
		return db.StateWrite{}, err
	}
	if err := write.Follows(head); err != nil {
		return db.StateWrite{}, err
	}
	chain, err := s.chainToExtend(ctx, write)
	if err != nil {
		return db.StateWrite{}, err
	}

	// Without a predecessor the epoch is 0, so a genesis counts as an advance.
	before, _ := chain.Newest()
	for _, signed := range input.Entries {
		entry, err := chain.Append(signed)
		if err != nil {
			return db.StateWrite{}, entryError(err)
		}
		write.Entries = append(write.Entries, models.RegistryEntry{
			Seq:          entry.Seq,
			Epoch:        int64(entry.Epoch),
			EntryHashHex: entry.HashHex(),
			Body:         signed.Body,
			SigHex:       signed.Sig,
			CosigHex:     signed.Cosig,
		})
	}
	if err := write.BringsExpectedEntry(head); err != nil {
		return db.StateWrite{}, err
	}
	newest, _ := chain.Newest()
	write.Newest = models.RegistryHead{Seq: newest.Seq, EntryHashHex: newest.HashHex()}
	write.Epoch = int64(newest.Epoch)
	write.RecoveryKeyID = registry.RecoveryKeyID(newest.RecoveryKEMPK)
	if write.StartOver && sameScope(head.NewestBody, newest) {
		return db.StateWrite{}, ErrInvalidRegistryEntry
	}
	if newest.Epoch != before.Epoch &&
		(input.Blob == nil || input.RecoveryPackage == nil || len(input.Deliveries) != len(newest.Devices)) {
		return db.StateWrite{}, ErrInvalidStateWrite
	}

	if write.Deliveries, err = judgeDeliveries(newest, input.Deliveries); err != nil {
		return db.StateWrite{}, err
	}
	if input.RecoveryPackage != nil {
		body, err := registry.VerifyDelivery(newest, *input.RecoveryPackage)
		if err != nil || body.RecipientID != registry.Recovery {
			return db.StateWrite{}, ErrInvalidRecoveryPackage
		}
		write.RecoveryPackage = &models.RecoveryPackageV2{
			RecoveryKeyID: write.RecoveryKeyID,
			Epoch:         write.Epoch,
			Body:          input.RecoveryPackage.Body,
			SigHex:        input.RecoveryPackage.Sig,
		}
		if replacement := input.PackageReplacement; replacement != nil {
			if err := registry.VerifyPackageReplacement(newest, body.SenderID, replacement.ReplacesHex, input.RecoveryPackage.Body, replacement.SigHex); err != nil {
				return db.StateWrite{}, ErrInvalidRecoveryPackage
			}
			if registry.PackageHashHex(head.RecoveryPackageBody) != replacement.ReplacesHex {
				return db.StateWrite{}, ErrRecoveryPackageConflict
			}
			write.ReplacedPackageBody = head.RecoveryPackageBody
		}
	}
	if input.Blob != nil {
		if err := s.judgeStateBlob(&write, newest, *input.Blob); err != nil {
			return db.StateWrite{}, err
		}
		if err := write.NamesStoredBlob(head); err != nil {
			return db.StateWrite{}, err
		}
	}
	return write, nil
}

// chainToExtend returns the chain the entries follow: an empty one for a first
// entry and for a start-over, which brings a whole chain of its own and must
// also work over a damaged one.
func (s *SyncService) chainToExtend(ctx context.Context, write db.StateWrite) (*registry.Chain, error) {
	if write.StartOver || write.ExpectedRegistryHashHex == "" {
		return registry.Restore(nil)
	}
	bodies, err := s.store.RegistryBodies(ctx, write.AccountID)
	if err != nil {
		return nil, err
	}
	chain, err := registry.Restore(bodies)
	if err != nil {
		return nil, err
	}
	// Another write may have landed since the head was read.
	if newest, ok := chain.Newest(); !ok || newest.HashHex() != write.ExpectedRegistryHashHex {
		return nil, db.ErrRegistryConflict
	}
	return chain, nil
}

// sameScope reports whether the stored newest entry, if it can be read at all,
// has the scope of the entry that is to replace it.
func sameScope(storedBody []byte, next registry.Entry) bool {
	stored, err := registry.ParseEntry(storedBody)
	return err == nil && stored.ScopeID == next.ScopeID
}

func judgeDeliveries(newest registry.Entry, deliveries []SignedObject) ([]models.EpochDelivery, error) {
	judged := make([]models.EpochDelivery, 0, len(deliveries))
	seen := make(map[string]struct{}, len(deliveries))
	for _, signed := range deliveries {
		body, err := registry.VerifyDelivery(newest, signed)
		if err != nil || body.RecipientID == registry.Recovery {
			return nil, ErrInvalidDelivery
		}
		if _, twice := seen[body.RecipientID]; twice {
			return nil, ErrInvalidDelivery
		}
		seen[body.RecipientID] = struct{}{}
		judged = append(judged, models.EpochDelivery{
			RecipientID: body.RecipientID,
			Epoch:       int64(body.Epoch),
			Body:        signed.Body,
			SigHex:      signed.Sig,
		})
	}
	return judged, nil
}

// judgeStateBlob adds the request's blob to write. A start-over's blob opens a
// new scope and may count from 1; any other advances the stored generation.
func (s *SyncService) judgeStateBlob(write *db.StateWrite, newest registry.Entry, input PutBlobInput) error {
	expected := &write.ExpectedGeneration
	if write.StartOver {
		expected = nil
	}
	blob, ceiling, err := s.validatedBlob(write.AccountID, input, expected)
	if err != nil {
		return err
	}
	if blob.SchemaVersion < minProtocol2SchemaVersion {
		return ErrInvalidBlob
	}
	if expected != nil && blob.Generation <= *expected && *expected <= db.LegacyRowFloor(ceiling) {
		return ErrStaleGeneration
	}
	if err := verifyListedBlob(newest, &blob); err != nil {
		return err
	}
	write.Blob, write.GenerationCeiling = &blob, ceiling
	return nil
}

// verifyListedBlob checks a blob's envelope against the newest registry entry
// and gives the blob its header record.
func verifyListedBlob(newest registry.Entry, blob *models.EncryptedBlob) error {
	record, err := registry.VerifyEnvelope(newest, blob.Ciphertext, blob.Generation)
	switch {
	case errors.Is(err, registry.ErrEnvelopeState):
		return ErrBlobRegistryMismatch
	case err != nil:
		return ErrInvalidBlob
	}
	blob.HeaderRecord = record
	return nil
}

// blobRegistryHash returns the hash of the registry entry a PUT /sync/blob was
// checked against, empty for an account without a registry, whose blob stays
// opaque to the server. While the chain lacks the entry ovumcy-managed
// remembers, it takes no blob: only POST /sync/state can bring the entry back.
// A checked blob leaves with its header record.
func (s *SyncService) blobRegistryHash(ctx context.Context, blob *models.EncryptedBlob) (string, error) {
	head, err := s.store.ReadStateHead(ctx, blob.AccountID)
	if err != nil || head.RegistryHashHex == "" && head.ExpectedEntry == nil {
		return "", err
	}
	if blob.SchemaVersion < minProtocol2SchemaVersion {
		return "", ErrProtocol2Required
	}
	if head.ExpectedEntry != nil {
		return "", ErrNamedEntryMissing
	}
	newest, err := registry.ParseEntry(head.NewestBody)
	if err != nil {
		return "", registry.ErrStoredChain
	}
	return head.RegistryHashHex, verifyListedBlob(newest, blob)
}

func entryError(err error) error {
	switch {
	case errors.Is(err, registry.ErrTooLarge):
		return ErrRegistryEntryTooLarge
	case errors.Is(err, registry.ErrUnsupported):
		return ErrRegistryEntryUnsupported
	case errors.Is(err, registry.ErrLastPlaces):
		return ErrRegistryLastPlaces
	case errors.Is(err, registry.ErrChainFull):
		return ErrRegistryFull
	}
	return ErrInvalidRegistryEntry
}

// stateWriteError maps the store's refusals; a service error passes through.
func (u StepUp) stateWriteError(err error) error {
	switch {
	case errors.Is(err, db.ErrRegistryConflict):
		return ErrRegistryConflict
	case errors.Is(err, db.ErrStaleGeneration):
		return ErrStaleGeneration
	case errors.Is(err, db.ErrStartOverRequired):
		return ErrStartOverRequired
	case errors.Is(err, db.ErrNamedEntryMissing):
		return ErrNamedEntryMissing
	case errors.Is(err, db.ErrRecoveryPackageConflict):
		return ErrRecoveryPackageConflict
	case errors.Is(err, db.ErrStatePermissionRequired):
		return ErrStatePermissionRequired
	case errors.Is(err, db.ErrStateWritesClosed):
		return ErrManagedStepUp
	}
	return u.writeError(err)
}

// WithSessionsEndedObserver returns ctx carrying observe, which a write that
// ended sessions or dropped a device row on its own account runs after its
// commit, so the transport can record it.
func WithSessionsEndedObserver(ctx context.Context, observe func(models.SessionsEnded)) context.Context {
	return db.WithSessionsEndedObserver(ctx, observe)
}
