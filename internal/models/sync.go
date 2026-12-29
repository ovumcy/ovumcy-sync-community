package models

import "time"

type Account struct {
	ID                  string
	Login               string
	PasswordHash        string
	RecoveryCodeHash    string
	Mode                string
	PremiumActive       bool
	CreatedAt           time.Time
	TOTPSecretEncrypted string
	TOTPEnabled         bool
	TOTPLastUsedStep    int64
	// BridgeStateWrites: the managed service issues state permissions for this
	// managed account, so its protocol 2 state may be written.
	BridgeStateWrites bool
}

type PasswordResetToken struct {
	AccountID string
	TokenHash string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type TOTPChallenge struct {
	ChallengeIDHash string
	AccountID       string
	CreatedAt       time.Time
	ExpiresAt       time.Time
	// FailedAttempts is read back only; IncrementTOTPChallengeFailedAttempts
	// is its one writer.
	FailedAttempts int
}

type Session struct {
	ID         string
	AccountID  string
	TokenHash  string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	// ExpectedPhraseFingerprintHex is set only on a managed-bridge session
	// whose mint named the account's current phrase fingerprint; a first
	// recovery-key package stored through the session must carry it.
	ExpectedPhraseFingerprintHex string
}

type Device struct {
	DeviceID    string    `json:"device_id"`
	AccountID   string    `json:"-"`
	DeviceLabel string    `json:"device_label"`
	CreatedAt   time.Time `json:"created_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

type EncryptedBlob struct {
	AccountID      string    `json:"-"`
	SchemaVersion  int       `json:"schema_version"`
	Generation     int64     `json:"generation"`
	ChecksumSHA256 string    `json:"checksum_sha256"`
	Ciphertext     []byte    `json:"-"`
	CiphertextSize int       `json:"ciphertext_size"`
	UpdatedAt      time.Time `json:"updated_at"`
	// HeaderRecord goes into the header log with a write under a signed device
	// registry; it is empty on every other write and on a read.
	HeaderRecord []byte `json:"-"`
}

type RecoveryKeyPackage struct {
	AccountID            string    `json:"-"`
	Algorithm            string    `json:"algorithm"`
	KDF                  string    `json:"kdf"`
	MnemonicWordCount    int       `json:"mnemonic_word_count"`
	WrapNonceHex         string    `json:"wrap_nonce_hex"`
	WrappedMasterKeyHex  string    `json:"wrapped_master_key_hex"`
	PhraseFingerprintHex string    `json:"phrase_fingerprint_hex"`
	UpdatedAt            time.Time `json:"updated_at"`
}

type CapabilityDocument struct {
	Mode              string `json:"mode"`
	SyncEnabled       bool   `json:"sync_enabled"`
	PremiumActive     bool   `json:"premium_active"`
	RecoverySupported bool   `json:"recovery_supported"`
	PushSupported     bool   `json:"push_supported"`
	PortalSupported   bool   `json:"portal_supported"`
	AdvancedInsights  bool   `json:"advanced_cloud_insights"`
	MaxDevices        int    `json:"max_devices"`
	MaxBlobBytes      int64  `json:"max_blob_bytes"`
	// AtomicRekey reports PUT /sync/rekey; clients fall back to the
	// recovery-key PUT then the blob PUT when it is absent.
	AtomicRekey bool `json:"atomic_rekey"`
	// BlobCreateIfAbsent reports that PUT /sync/blob accepts
	// expected_generation 0 (write only while no blob is stored); older
	// servers answer 400 invalid_blob to it.
	BlobCreateIfAbsent bool `json:"blob_create_if_absent"`
	// LoginDeviceID reports that POST /auth/login accepts the optional
	// device_id; older servers answer 400 invalid_json to it.
	LoginDeviceID bool `json:"login_device_id"`
	// ProtocolVersions lists the sync protocols this server carries in full.
	// 2 is the signed device registry with POST /sync/state; a managed account
	// is told 1 alone while it cannot change its phrase or start over.
	ProtocolVersions []int `json:"protocol_versions"`
	// Features names optional parts of a listed protocol; never null.
	// "header_log" reports GET /sync/header-log.
	Features []string `json:"features"`
}
