package models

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

// RegistryPage is a run of entries in seq order beside the newest entry's
// name, read together. Newest is nil when the account has no registry.
type RegistryPage struct {
	Newest  *RegistryHead
	Entries []RegistryEntry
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
