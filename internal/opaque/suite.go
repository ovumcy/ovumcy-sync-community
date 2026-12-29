package opaque

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"

	"filippo.io/bigmod"
	"filippo.io/nistec"
)

// The suite: OPAQUE-3DH with P256-SHA256, HKDF-SHA-256, HMAC-SHA-256, SHA-256
// and P-256 (RFC 9807, section 7). Sizes in bytes.
const (
	pointBytes  = 33
	scalarBytes = 32
	hashBytes   = 32
	nonceBytes  = 32

	requestBytes  = pointBytes
	responseBytes = 2 * pointBytes
	envelopeBytes = nonceBytes + hashBytes
	recordBytes   = pointBytes + hashBytes + envelopeBytes
	ke1Bytes      = pointBytes + nonceBytes + pointBytes
	ke2Bytes      = pointBytes + nonceBytes + pointBytes + envelopeBytes + nonceBytes + pointBytes + hashBytes
	ke3Bytes      = hashBytes

	// maxPrefixed is the longest value a two-byte length can announce.
	maxPrefixed = 0xffff
)

// ErrMessage: a received value has the wrong form or length, or is no point of
// the curve.
var ErrMessage = errors.New("opaque: malformed message")

// groupOrder is the order of P-256. wideOrder is 2^384 + 1, larger than every
// hash that is reduced modulo groupOrder.
var (
	groupOrder = newModulus([]byte{
		0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
	})
	wideOrder = newModulus(append(append([]byte{1}, make([]byte, wideHashBytes-1)...), 1))
)

func newModulus(n []byte) *bigmod.Modulus {
	modulus, err := bigmod.NewModulus(n)
	if err != nil {
		panic("opaque: modulus: " + err.Error()) // codecov:ignore -- both moduli are constants above.
	}
	return modulus
}

// decodeText decodes the base64 text of a message of size bytes. Text that does
// not encode back to itself (line breaks, stray bits) is refused.
func decodeText(text string, size int) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(raw) != size {
		return nil, ErrMessage
	}
	if base64.StdEncoding.EncodeToString(raw) != text {
		return nil, ErrMessage
	}
	return raw, nil
}

// decodePoint accepts the compressed form of a point of the curve and nothing
// else. The length is a check of its own: nistec also reads the uncompressed
// form and the identity as one zero byte.
func decodePoint(encoded []byte) (*nistec.P256Point, error) {
	if len(encoded) != pointBytes {
		return nil, ErrMessage
	}
	point, err := nistec.NewP256Point().SetBytes(encoded)
	if err != nil {
		return nil, ErrMessage
	}
	return point, nil
}

// decodeScalar accepts a number below the group order. Zero is refused where it
// is used: every product with it is the identity.
func decodeScalar(encoded []byte) ([]byte, error) {
	if len(encoded) != scalarBytes {
		return nil, ErrMessage
	}
	scalar, err := bigmod.NewNat().SetBytes(encoded, groupOrder)
	if err != nil {
		return nil, ErrMessage
	}
	return scalar.Bytes(groupOrder), nil
}

// multiply returns the encoded product and refuses the identity.
func multiply(scalar []byte, point *nistec.P256Point) ([]byte, error) {
	product, err := nistec.NewP256Point().ScalarMult(point, scalar)
	if err != nil || product.IsInfinity() == 1 {
		return nil, ErrMessage
	}
	return product.BytesCompressed(), nil
}

func publicKey(scalar []byte) ([]byte, error) {
	return multiply(scalar, nistec.NewP256Point().SetGenerator())
}

const (
	oprfContext   = "OPRFV1-\x00-P256-SHA256"
	wideHashBytes = 48

	infoOPRFKey = "OPAQUE-DeriveKeyPair"
	infoDHKey   = "OPAQUE-DeriveDiffieHellmanKeyPair"
)

// deriveKeyPair is DeriveKeyPair of RFC 9497, section 3.2.1, in the base mode.
func deriveKeyPair(seed []byte, info string) (private, public []byte, err error) {
	input := append([]byte{}, seed...)
	input, err = appendPrefixed(input, []byte(info))
	if err != nil {
		return nil, nil, err // codecov:ignore -- info is one of the two constants above.
	}
	for counter := range 256 {
		scalar := hashToScalar(append(input, byte(counter)), "DeriveKeyPair"+oprfContext)
		if scalar.IsZero() == 0 {
			private = scalar.Bytes(groupOrder)
			public, err = publicKey(private)
			return private, public, err
		}
	}
	return nil, nil, ErrMessage // codecov:ignore -- 256 hashes in a row that are zero modulo the group order.
}

// hashToScalar is hash_to_field of RFC 9380 with expand_message_xmd and SHA-256.
// The reduction runs in constant time (RFC 9497, section 7.4).
func hashToScalar(message []byte, domain string) *bigmod.Nat {
	domainSuffix := append([]byte(domain), byte(len(domain))) // #nosec G115 -- a short constant, see deriveKeyPair.
	hash := sha256.New()
	hash.Write(make([]byte, sha256.BlockSize))
	hash.Write(message)
	hash.Write([]byte{0, wideHashBytes, 0})
	hash.Write(domainSuffix)
	first := hash.Sum(nil)

	block := make([]byte, hashBytes)
	var uniform []byte
	for i := byte(1); len(uniform) < wideHashBytes; i++ {
		for j := range block {
			block[j] ^= first[j]
		}
		hash.Reset()
		hash.Write(block)
		hash.Write([]byte{i})
		hash.Write(domainSuffix)
		block = hash.Sum(nil)
		uniform = append(uniform, block...)
	}
	return reduceWide(uniform[:wideHashBytes])
}

// reduceWide reduces 48 bytes modulo the group order.
func reduceWide(uniform []byte) *bigmod.Nat {
	wide, err := bigmod.NewNat().SetBytes(uniform, wideOrder)
	if err != nil {
		panic("opaque: reduce: " + err.Error()) // codecov:ignore -- 48 bytes are always below 2^384 + 1.
	}
	return bigmod.NewNat().Mod(wide, groupOrder)
}

func expand(secret []byte, info string, size int) []byte {
	out, err := hkdf.Expand(sha256.New, secret, info, size)
	if err != nil {
		panic("opaque: hkdf: " + err.Error()) // codecov:ignore -- fails only for more than 255 blocks, or keys under 14 bytes in FIPS-only mode.
	}
	return out
}

func extract(secret []byte) []byte {
	out, err := hkdf.Extract(sha256.New, secret, nil)
	if err != nil {
		panic("opaque: hkdf: " + err.Error()) // codecov:ignore -- as for expand.
	}
	return out
}

// expandLabel is Expand-Label of RFC 9807, section 6.4.2.
func expandLabel(secret []byte, label string, context []byte) []byte {
	label = "OPAQUE-" + label
	info := []byte{0, hashBytes, byte(len(label))} // #nosec G115 -- one of the short labels of the RFC.
	info = append(info, label...)
	info = append(info, byte(len(context))) // #nosec G115 -- the context is empty or one hash.
	info = append(info, context...)
	return expand(secret, string(info), hashBytes)
}

func mac(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, part := range parts {
		m.Write(part)
	}
	return m.Sum(nil)
}

// appendPrefixed appends value after its length in two bytes.
func appendPrefixed(dst, value []byte) ([]byte, error) {
	if len(value) > maxPrefixed {
		return nil, ErrMessage
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(value))) // #nosec G115 -- checked above.
	return append(dst, value...), nil
}
