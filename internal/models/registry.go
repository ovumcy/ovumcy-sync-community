package models

import "time"

// RegistryEntry is one stored entry of an account's signed device registry.
// Body is the exact bytes the client signed. CosigHex is empty unless the
// entry changes the recovery keys.
type RegistryEntry struct {
	Seq          int64
	Epoch        int64
	EntryHashHex string
	Body         []byte
	SigHex       string
	CosigHex     string
}

// RegistryHead names the newest entry of a registry.
type RegistryHead struct {
	Seq          int64
	EntryHashHex string
}

// ManagedState is what a bridge mint reads of a managed account's keys and
// registry; nil fields mean that nothing of the kind is stored.
type ManagedState struct {
	PhraseFingerprintHex *string
	RecoveryKeyID        *string
	NewestEntry          *RegistryHead
	// NamedEntryMissing: the chain lacks the entry the managed service named.
	NamedEntryMissing bool
}

// StatePermission lets a managed account make one phrase change or start-over
// that ends in RecoveryKeyID. Only the token's hash is stored.
type StatePermission struct {
	AccountID     string
	TokenHash     string
	Operation     string
	RecoveryKeyID string
	ExpiresAt     time.Time
}

// RegistryPage is a run of entries in seq order beside the newest entry's
// name, read together. Newest is nil when the account has no registry.
type RegistryPage struct {
	Newest  *RegistryHead
	Entries []RegistryEntry
}

// HeaderLogPage is a run of header records in counter order beside the newest
// record's counter, read together. NewestCounter is nil for an empty log.
type HeaderLogPage struct {
	NewestCounter *int64
	Records       [][]byte
}

// EpochDelivery is the current epoch key sealed to one listed device.
type EpochDelivery struct {
	RecipientID string
	Epoch       int64
	Body        []byte
	SigHex      string
}

// RecoveryPackageV2 is the current epoch key sealed to the recovery key.
type RecoveryPackageV2 struct {
	RecoveryKeyID string
	Epoch         int64
	Body          []byte
	SigHex        string
}
