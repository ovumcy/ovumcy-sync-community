package registry

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

// The layout of a v5 blob: a fixed header, the nonce, the ciphertext and the
// author's signature. Integers are big-endian.
const (
	envelopeFormat = 5
	envelopeSuite  = 1

	scopeOffset       = 2
	epochOffset       = scopeOffset + idBytes
	counterOffset     = epochOffset + 4
	registrySeqOffset = counterOffset + 8
	authorOffset      = registrySeqOffset + 8 + hashBytes
	headerBytes       = authorOffset + idBytes
	nonceBytes        = 24
	// The plaintext starts with its 4-byte length, and the cipher adds a tag.
	minCiphertextBytes = 4 + 16
	minEnvelopeBytes   = headerBytes + nonceBytes + minCiphertextBytes + signatureBytes

	ciphertextOffset = headerBytes + nonceBytes
	// headInputBytes is the part of a header record that the head hashes.
	headInputBytes = ciphertextOffset + sha256.Size
	// HeaderRecordBytes is the size of one entry of the header log: the header,
	// the nonce, the SHA-256 of the ciphertext and the signature.
	HeaderRecordBytes = headInputBytes + signatureBytes
)

var (
	ErrEnvelope = errors.New("registry: malformed or wrongly signed blob envelope")
	// ErrEnvelopeState: the envelope is well formed but belongs to another
	// state than the newest entry, or its author is not listed there.
	ErrEnvelopeState = errors.New("registry: blob does not belong to the newest entry")
)

// VerifyEnvelope checks a v5 blob against the newest entry and the generation
// it is stored under: scope, epoch, counter, a listed author, a registry_seq
// the chain has reached and the author's signature. A higher registry_seq means
// that the author has verified entries this server lacks (ErrEnvelopeState). It
// reads the public header and hashes the ciphertext; it neither has nor needs a
// key that opens it. prev_head is left to the reading device. The returned
// header record is the blob's entry in the account's header log.
func VerifyEnvelope(newest Entry, envelope []byte, generation int64) ([]byte, error) {
	if len(envelope) < minEnvelopeBytes || envelope[0] != envelopeFormat || envelope[1] != envelopeSuite {
		return nil, ErrEnvelope
	}
	counter := binary.BigEndian.Uint64(envelope[counterOffset:])
	if generation <= 0 || counter != uint64(generation) {
		return nil, ErrEnvelope
	}
	author, listed := findDevice(newest.Devices, hex.EncodeToString(envelope[authorOffset:headerBytes]))
	if !listed || hex.EncodeToString(envelope[scopeOffset:epochOffset]) != newest.ScopeID ||
		binary.BigEndian.Uint32(envelope[epochOffset:]) != newest.Epoch ||
		binary.BigEndian.Uint64(envelope[registrySeqOffset:]) > uint64(newest.Seq) { // #nosec G115 -- a parsed entry's seq is never negative
		return nil, ErrEnvelopeState
	}
	record := headerRecord(envelope)
	head := recordHead(record)
	if !verifySignature(author.SigPK, "ovumcy/v2/blob-sig", head[:], hex.EncodeToString(record[headInputBytes:])) {
		return nil, ErrEnvelope
	}
	return record, nil
}

func headerRecord(envelope []byte) []byte {
	signatureOffset := len(envelope) - signatureBytes
	ciphertext := sha256.Sum256(envelope[ciphertextOffset:signatureOffset])
	record := make([]byte, 0, HeaderRecordBytes)
	record = append(record, envelope[:ciphertextOffset]...)
	record = append(record, ciphertext[:]...)
	return append(record, envelope[signatureOffset:]...)
}

// recordHead is the head of the envelope a header record describes.
func recordHead(record []byte) [sha256.Size]byte {
	hash := sha256.New()
	hash.Write([]byte("ovumcy/v2/head"))
	hash.Write(record[:headInputBytes])
	return [sha256.Size]byte(hash.Sum(nil))
}
