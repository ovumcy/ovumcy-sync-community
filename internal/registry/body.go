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
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
)

const (
	// MaxEntryBytes bounds one entry body. A device takes 1,929 bytes and the
	// rest about 2.1 KB, so it holds 32 devices.
	MaxEntryBytes = 64 << 10
	// MaxChainEntries bounds one chain; past it only a start-over helps.
	MaxChainEntries = 512
	// firstOfLastPlaces is the first seq of the places kept for removals.
	firstOfLastPlaces = MaxChainEntries - 64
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
	commitmentBytes  = 32
	signingKeyBytes  = 32
	signatureBytes   = 64
	mlkemKeyBytes    = 1184
	sealingKeyBytes  = mlkemKeyBytes + 32
	encapsulatedSize = 1120
	sealedKeyBytes   = 32 + 16
	// A sealed label is a nonce, 64 bytes of padded text and a tag. With a free
	// length one device could fill the entry.
	labelBytes = 24 + 64 + 16
	maxInteger = 1<<53 - 1
)

var (
	ErrTooLarge  = errors.New("registry: body too large")
	ErrMalformed = errors.New("registry: malformed object")
	// ErrUnsupported: an entry of a later format or protocol. It says nothing
	// about a signature, which is checked later.
	ErrUnsupported = errors.New("registry: entry of a later format or protocol")
)

// Signed is one object as it travels: the exact signed bytes and lowercase hex
// signatures. Cosig is empty when the object carries none.
type Signed struct {
	Body  []byte
	Sig   string
	Cosig string
}

// UnmarshalJSON reads the members by their exact names, which encoding/json
// does not do for a struct, and passes over any other member as the app does. A
// body that is missing, no text or in a second base64 spelling leaves Body
// empty, and a signature of the wrong type becomes text that is none: both are
// refused later, after an entry of a later format has been told apart.
//
// Unknown members are not kept: a map of them would take many times the size of
// the request.
func (s *Signed) UnmarshalJSON(data []byte) error {
	*s = Signed{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	opening, err := decoder.Token()
	if err != nil {
		return err
	}
	if opening == nil { // null, as for any other struct
		return nil
	}
	if opening != json.Delim('{') {
		return errors.New("registry: signed object is no JSON object")
	}
	var encoded, sig, cosig, skipped json.RawMessage
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return err
		}
		member := &skipped
		switch name {
		case "body":
			member = &encoded
		case "sig":
			member = &sig
		case "cosig":
			member = &cosig
		}
		if err := decoder.Decode(member); err != nil {
			return err
		}
	}
	s.Sig, s.Cosig = signatureText(sig), signatureText(cosig)
	var text string
	if json.Unmarshal(encoded, &text) != nil {
		return nil
	}
	// Longer than any object may be: kept only as far as the size check needs.
	if len(text) > base64.StdEncoding.EncodedLen(MaxEntryBytes) {
		s.Body = []byte(text[:MaxEntryBytes+1])
		return nil
	}
	body, err := base64.StdEncoding.DecodeString(text)
	if err == nil && base64.StdEncoding.EncodeToString(body) == text {
		s.Body = body
	}
	return nil
}

// signatureText returns the text of a member, empty only for an absent one. An
// empty text or another type keeps its JSON spelling, which is no signature.
func signatureText(member json.RawMessage) string {
	var text string
	if json.Unmarshal(member, &text) != nil || text == "" {
		return string(member)
	}
	return text
}

func (s Signed) signaturesWellFormed() bool {
	return isHex(s.Sig, signatureBytes) && (s.Cosig == "" || isHex(s.Cosig, signatureBytes))
}

// The field order of the structs below is the wire order.

type Device struct {
	DeviceID string `json:"device_id"`
	SigPK    string `json:"sig_pk"`
	KEMSuite int    `json:"kem_suite"`
	KEMPK    []byte `json:"kem_pk"`
	LabelCT  []byte `json:"label_ct"`
}

type EntryBody struct {
	Format           int      `json:"format"`
	ScopeID          string   `json:"scope_id"`
	Seq              int64    `json:"seq"`
	Prev             string   `json:"prev"`
	Epoch            uint32   `json:"epoch"`
	EpochKeyCommit   string   `json:"epoch_key_commit"`
	MinProtocol      int64    `json:"min_protocol"`
	RecoverySigPK    string   `json:"recovery_sig_pk"`
	RecoveryKEMSuite int      `json:"recovery_kem_suite"`
	RecoveryKEMPK    []byte   `json:"recovery_kem_pk"`
	Devices          []Device `json:"devices"`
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
	if err := checkFormat(body); err != nil {
		return Entry{}, err
	}
	parsed, err := decodeStrict(body, MaxEntryBytes, EntryBody.wellFormed)
	if err != nil {
		return Entry{}, err
	}
	if parsed.MinProtocol > protocolVersion {
		return Entry{}, ErrUnsupported
	}
	return Entry{EntryBody: parsed, Hash: entryHash(body)}, nil
}

// readSigned is ParseEntry for an entry as it travels. The form of the
// signatures counts only once the format is known: a later one may sign in
// another way.
func readSigned(signed Signed) (Entry, error) {
	if err := checkFormat(signed.Body); err != nil {
		return Entry{}, err
	}
	if !signed.signaturesWellFormed() {
		return Entry{}, ErrMalformed
	}
	return ParseEntry(signed.Body)
}

// checkFormat takes the first two steps of reading an entry: its size, and the
// format from its first bytes. No JSON parser decides the format, because
// parsers disagree about repeated names and letter case, and the app has to
// give the same answer.
func checkFormat(body []byte) error {
	if len(body) > MaxEntryBytes {
		return ErrTooLarge
	}
	rest, named := bytes.CutPrefix(body, []byte(`{"format":`))
	number, _, ended := bytes.Cut(rest, []byte(","))
	if !named || !ended || len(number) == 0 || number[0] == '0' || len(bytes.Trim(number, "0123456789")) != 0 {
		return ErrMalformed
	}
	if string(number) != strconv.Itoa(formatVersion) {
		return ErrUnsupported
	}
	return nil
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
	if b.Format != formatVersion || b.MinProtocol < protocolVersion || b.MinProtocol > maxInteger ||
		b.RecoveryKEMSuite != kemSuiteXWing || !isHex(b.ScopeID, idBytes) || !isHex(b.Prev, hashBytes) ||
		!isHex(b.EpochKeyCommit, commitmentBytes) || !isHex(b.RecoverySigPK, signingKeyBytes) ||
		b.Seq < 0 || b.Seq > maxInteger || b.Epoch == 0 || len(b.RecoveryKEMPK) != sealingKeyBytes ||
		!isDeviceIDOrRecovery(b.Signer) || b.Cosigner != nil && *b.Cosigner != Recovery {
		return false
	}
	// null decodes to a nil slice and encodes back to null.
	if b.Devices == nil {
		return false
	}
	for _, device := range b.Devices {
		if !device.wellFormed() {
			return false
		}
	}
	return true
}

func (d Device) wellFormed() bool {
	return isHex(d.DeviceID, idBytes) && isHex(d.SigPK, signingKeyBytes) && d.KEMSuite == kemSuiteXWing &&
		len(d.KEMPK) == sealingKeyBytes && len(d.LabelCT) == labelBytes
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
