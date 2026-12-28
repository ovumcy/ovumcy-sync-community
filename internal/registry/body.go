// Package registry reads and checks the signed objects of protocol 2: entries
// of the signed device registry and sealed epoch-key deliveries.
//
// The checks are admission only. They keep a session without a device key from
// filling an append-only list; a device trusts nothing but its own
// verification. The package holds no secret, opens no delivery and knows
// neither HTTP nor the database.
package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const (
	// MaxEntryBytes bounds one entry body. A device takes about 1.9 KB and a
	// revoked id 35 bytes, so it holds about 30 devices.
	MaxEntryBytes = 64 << 10
	// MaxChainEntries bounds one chain; past it only a start-over helps.
	MaxChainEntries = 512
	// MaxDeliveryBytes bounds one delivery body, which is about 1.8 KB.
	MaxDeliveryBytes = 4 << 10
)

// Recovery names the recovery key where a device id could stand.
const Recovery = "recovery"

const (
	formatVersion    = 1
	protocolVersion  = 2
	kemSuiteXWing    = 1
	idBytes          = 16
	hashBytes        = 32
	signingKeyBytes  = 32
	signatureBytes   = 64
	mlkemKeyBytes    = 1184
	sealingKeyBytes  = mlkemKeyBytes + 32
	encapsulatedSize = 1120
	sealedKeyBytes   = 32 + 16
	// A sealed label is a nonce, a tag and at least one byte.
	minLabelBytes = 24 + 16 + 1
	maxInteger    = 1<<53 - 1
)

var (
	ErrTooLarge  = errors.New("registry: body too large")
	ErrMalformed = errors.New("registry: malformed body")
)

// Signed is one object as it travels: the exact signed bytes and lowercase hex
// signatures. Cosig is empty when the object carries none.
type Signed struct {
	Body  []byte
	Sig   string
	Cosig string
}

// The field order of the structs below is the wire order.

type Device struct {
	DeviceID string `json:"device_id"`
	SigPK    string `json:"sig_pk"`
	KEMSuite int    `json:"kem_suite"`
	KEMPK    []byte `json:"kem_pk"`
	AddedSeq int64  `json:"added_seq"`
	LabelCT  []byte `json:"label_ct"`
}

type EntryBody struct {
	Format           int      `json:"format"`
	ScopeID          string   `json:"scope_id"`
	Seq              int64    `json:"seq"`
	Prev             string   `json:"prev"`
	Epoch            uint32   `json:"epoch"`
	MinProtocol      int      `json:"min_protocol"`
	RecoverySigPK    string   `json:"recovery_sig_pk"`
	RecoveryKEMSuite int      `json:"recovery_kem_suite"`
	RecoveryKEMPK    []byte   `json:"recovery_kem_pk"`
	Devices          []Device `json:"devices"`
	Revoked          []string `json:"revoked"`
	Signer           string   `json:"signer"`
	Cosigner         *string  `json:"cosigner"`
}

type DeliveryBody struct {
	Format       int    `json:"format"`
	ScopeID      string `json:"scope_id"`
	Epoch        uint32 `json:"epoch"`
	RecipientID  string `json:"recipient_id"`
	RegistryHash string `json:"registry_hash"`
	KEMSuite     int    `json:"kem_suite"`
	Enc          []byte `json:"enc"`
	CT           []byte `json:"ct"`
	SenderID     string `json:"sender_id"`
}

// Entry is a parsed entry body with its hash.
type Entry struct {
	EntryBody
	Hash [sha256.Size]byte
}

func (e Entry) HashHex() string {
	return hex.EncodeToString(e.Hash[:])
}

// ParseEntry reads one entry body and refuses any spelling other than the one
// a writer emits. Whether the entry may follow another one is Chain's.
func ParseEntry(body []byte) (Entry, error) {
	parsed, err := decodeStrict(body, MaxEntryBytes, EntryBody.wellFormed)
	if err != nil {
		return Entry{}, err
	}
	return Entry{EntryBody: parsed, Hash: entryHash(body)}, nil
}

// ParseDelivery reads one delivery body as strictly as ParseEntry.
func ParseDelivery(body []byte) (DeliveryBody, error) {
	return decodeStrict(body, MaxDeliveryBytes, DeliveryBody.wellFormed)
}

// RecoveryKeyID is the server-visible tag of a recovery sealing key.
func RecoveryKeyID(recoveryKEMPK []byte) string {
	sum := sha256.Sum256(recoveryKEMPK)
	return hex.EncodeToString(sum[:idBytes])
}

// decodeStrict accepts a body only when encoding the result again gives the
// same bytes. encoding/json ignores letter case and takes the last of repeated
// members; the comparison refuses both, and white space, another order and
// unknown members with them.
func decodeStrict[T any](body []byte, limit int, wellFormed func(T) bool) (T, error) {
	var value, none T
	if len(body) > limit {
		return none, ErrTooLarge
	}
	if json.Unmarshal(body, &value) != nil || !wellFormed(value) {
		return none, ErrMalformed
	}
	again, err := json.Marshal(value)
	if err != nil || !bytes.Equal(again, body) {
		return none, ErrMalformed
	}
	return value, nil
}

func (b EntryBody) wellFormed() bool {
	if b.Format != formatVersion || b.MinProtocol != protocolVersion || b.RecoveryKEMSuite != kemSuiteXWing ||
		!isHex(b.ScopeID, idBytes) || !isHex(b.Prev, hashBytes) || !isHex(b.RecoverySigPK, signingKeyBytes) ||
		b.Seq < 0 || b.Seq > maxInteger || b.Epoch == 0 || len(b.RecoveryKEMPK) != sealingKeyBytes ||
		!isDeviceIDOrRecovery(b.Signer) || b.Cosigner != nil && *b.Cosigner != Recovery {
		return false
	}
	// null decodes to a nil slice and encodes back to null.
	if b.Devices == nil || b.Revoked == nil {
		return false
	}
	for _, device := range b.Devices {
		if !device.wellFormed() {
			return false
		}
	}
	for _, id := range b.Revoked {
		if !isHex(id, idBytes) {
			return false
		}
	}
	return true
}

func (d Device) wellFormed() bool {
	return isHex(d.DeviceID, idBytes) && isHex(d.SigPK, signingKeyBytes) && d.KEMSuite == kemSuiteXWing &&
		len(d.KEMPK) == sealingKeyBytes && d.AddedSeq >= 0 && d.AddedSeq <= maxInteger &&
		len(d.LabelCT) >= minLabelBytes
}

func (b DeliveryBody) wellFormed() bool {
	return b.Format == formatVersion && isHex(b.ScopeID, idBytes) && b.Epoch != 0 &&
		isDeviceIDOrRecovery(b.RecipientID) && isHex(b.RegistryHash, hashBytes) && b.KEMSuite == kemSuiteXWing &&
		len(b.Enc) == encapsulatedSize && len(b.CT) == sealedKeyBytes && isHex(b.SenderID, idBytes)
}

// IsDeviceID reports whether value is 16 bytes of lowercase hex.
func IsDeviceID(value string) bool {
	return isHex(value, idBytes)
}

func isDeviceIDOrRecovery(value string) bool {
	return value == Recovery || IsDeviceID(value)
}

func isHex(value string, byteLength int) bool {
	if len(value) != byteLength*2 {
		return false
	}
	for i := range len(value) {
		if c := value[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// entryHash is defined for a body of at most MaxEntryBytes.
func entryHash(body []byte) [sha256.Size]byte {
	hash := sha256.New()
	hash.Write([]byte("ovumcy/v2/registry-hash"))
	hash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(body)))) // #nosec G115 -- ParseEntry bounds the body at MaxEntryBytes before hashing it
	hash.Write(body)
	return [sha256.Size]byte(hash.Sum(nil))
}
