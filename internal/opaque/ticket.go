package opaque

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"time"
)

const (
	ticketLifetime = 2 * time.Minute
	ticketIDBytes  = 16
	expiryBytes    = 8
	keyIDField     = 1 + maxKeyID

	proofTicketBytes  = expiryBytes + ticketIDBytes + 4*hashBytes + keyIDField
	recordTicketBytes = expiryBytes + hashBytes + keyIDField
	sealOverhead      = 12 + 16 // Nonce and tag.
)

// ticketSealer keeps the server's state between two requests with the app:
// sealed under a key that lives as long as the process.
type ticketSealer struct{ aead cipher.AEAD }

func newTicketSealer() ticketSealer {
	block, err := aes.NewCipher(randomBytes(32))
	if err != nil {
		panic("opaque: ticket key: " + err.Error()) // codecov:ignore -- 32 bytes are a valid key.
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic("opaque: ticket key: " + err.Error()) // codecov:ignore -- fails only for a block that is not AES.
	}
	return ticketSealer{aead}
}

func (t ticketSealer) seal(plain []byte, label string) string {
	return encodeText(t.aead.Seal(nil, nil, plain, []byte(label))) // #nosec G407 -- NewGCMWithRandomNonce draws the nonce itself and takes none.
}

// open takes the ticket and the size of what is in it. The label names the
// kind of server and the purpose, so a ticket opens for nothing else.
func (t ticketSealer) open(ticket, label string, size int) ([]byte, error) {
	sealed, err := decodeText(ticket, size+sealOverhead)
	if err != nil {
		return nil, err
	}
	plain, err := t.aead.Open(nil, nil, sealed, []byte(label))
	if err != nil {
		return nil, ErrTicket
	}
	return plain, nil
}

// proofTicket is the state of a proof. Its size is the same for every name. The
// purpose is bound by the label; key id and profile of the stored record are
// part of the credential's digest.
type proofTicket struct {
	id, ke3, sessionKey []byte
	// Digests of the account's id and of its credential column; random bytes
	// where the name has no account to prove.
	account, credential []byte
	// newKeyID is the key set of the new record, for a password change only.
	newKeyID string
}

func (t proofTicket) encode(expires time.Time) []byte {
	out := appendExpiry(make([]byte, 0, proofTicketBytes), expires)
	for _, field := range [][]byte{t.id, t.ke3, t.sessionKey, t.account, t.credential} {
		out = append(out, field...)
	}
	return appendKeyID(out, t.newKeyID)
}

// decodeProofTicket takes what open returned: this server sealed it itself, and
// its size is right.
func decodeProofTicket(plain []byte) (proofTicket, time.Time) {
	expires, rest := cutExpiry(plain)
	var t proofTicket
	t.id, rest = rest[:ticketIDBytes:ticketIDBytes], rest[ticketIDBytes:]
	for _, field := range []*[]byte{&t.ke3, &t.sessionKey, &t.account, &t.credential} {
		*field, rest = rest[:hashBytes:hashBytes], rest[hashBytes:]
	}
	t.newKeyID = readKeyID(rest)
	return t, expires
}

// recordTicket is the state of a request for a new record.
type recordTicket struct {
	claim []byte // claimDigest of who asked.
	keyID string
}

func (t recordTicket) encode(expires time.Time) []byte {
	out := appendExpiry(make([]byte, 0, recordTicketBytes), expires)
	return appendKeyID(append(out, t.claim...), t.keyID)
}

func decodeRecordTicket(plain []byte) (recordTicket, time.Time) {
	expires, rest := cutExpiry(plain)
	return recordTicket{claim: rest[:hashBytes], keyID: readKeyID(rest[hashBytes:])}, expires
}

func appendExpiry(dst []byte, expires time.Time) []byte {
	return binary.BigEndian.AppendUint64(dst, uint64(expires.Unix())) // #nosec G115 -- a time after 1970.
}

func cutExpiry(plain []byte) (time.Time, []byte) {
	return time.Unix(int64(binary.BigEndian.Uint64(plain)), 0), plain[expiryBytes:] // #nosec G115 -- written by appendExpiry.
}

// appendKeyID pads the id, so that its length does not show.
func appendKeyID(dst []byte, id string) []byte {
	field := make([]byte, keyIDField)
	field[0] = byte(len(id)) // #nosec G115 -- at most maxKeyID, see validKeyID.
	copy(field[1:], id)
	return append(dst, field...)
}

func readKeyID(field []byte) string { return string(field[1 : 1+int(field[0])]) }

// splitProof reads <ticket>.<KE3>.<confirm>. The ticket is left as text.
func splitProof(text string) (ticket string, ke3, confirmation []byte, err error) {
	parts := strings.SplitN(text, ".", 4)
	if len(parts) != 3 {
		return "", nil, nil, ErrMessage
	}
	if ke3, err = decodeText(parts[1], ke3Bytes); err != nil {
		return "", nil, nil, err
	}
	if confirmation, err = decodeText(parts[2], hashBytes); err != nil {
		return "", nil, nil, err
	}
	return parts[0], ke3, confirmation, nil
}

// confirmation ties a proof to one action (an addition to the RFC).
func confirmation(sessionKey []byte, purpose Purpose, target string, body []byte) []byte {
	hash := sha256.Sum256(body)
	return mac(sessionKey, []byte("ovumcy/v2/opaque-confirm"), longPrefixed(string(purpose)), longPrefixed(target), hash[:])
}

// registrationMAC proves the server's half of a new record in a password change
// to the app (an addition to the RFC).
func registrationMAC(sessionKey []byte, profile byte, request, response []byte) []byte {
	return mac(sessionKey, []byte("ovumcy/v2/opaque-new-record"), []byte{profile}, request, response)
}

// claimDigest names who may use a ticket for a new record.
func claimDigest(name, holder string) []byte {
	return digest(string(longPrefixed(name)) + string(longPrefixed(holder)))
}

func longPrefixed(value string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(value))), value...) // #nosec G115 -- a name, a token or a path segment of one request.
}

func digest(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

// equal compares in constant time.
func equal(a, b []byte) bool { return hmac.Equal(a, b) }

func encodeText(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }
