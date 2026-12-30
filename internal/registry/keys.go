package registry

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/hex"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

// usableSigningKey refuses a point of small order, under which one signature
// fits every message, and a second spelling of a point. crypto/ed25519 accepts
// both and the app refuses both.
func usableSigningKey(keyHex string) bool {
	raw, err := hex.DecodeString(keyHex)
	if err != nil {
		return false
	}
	point, err := new(edwards25519.Point).SetBytes(raw)
	if err != nil || !bytes.Equal(point.Bytes(), raw) {
		return false
	}
	return new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 0
}

// usableSealingKey refuses an X-Wing key nobody can seal to: an ML-KEM part
// with a coefficient outside the modulus, or an X25519 point of low order.
// Such a key in the list would make every later epoch change fail. It also
// refuses a second spelling of the X25519 part, with the top bit set or a value
// not below 2^255 - 19: crypto/ecdh accepts both and the app refuses both.
func usableSealingKey(key []byte) bool {
	if len(key) != sealingKeyBytes {
		return false
	}
	lattice, curve := key[:mlkemKeyBytes], key[mlkemKeyBytes:]
	if _, err := mlkem.NewEncapsulationKey768(lattice); err != nil {
		return false
	}
	// SetBytes drops the top bit and reduces; Bytes returns the one reduced form.
	if u, err := new(field.Element).SetBytes(curve); err != nil || !bytes.Equal(u.Bytes(), curve) {
		return false
	}
	// The exchange fails exactly for a point of low order, whatever the scalar;
	// this one is a constant and protects nothing.
	probe, probeErr := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{1}, 32))
	point, pointErr := ecdh.X25519().NewPublicKey(curve)
	if probeErr != nil || pointErr != nil {
		return false // codecov:ignore -- X25519 takes every 32-byte string, and both are 32 bytes long here.
	}
	_, err := probe.ECDH(point)
	return err == nil
}

func verifyEntrySignature(keyHex string, hash [sha256.Size]byte, sigHex string) bool {
	return verifySignature(keyHex, "ovumcy/v2/registry-sig", hash[:], sigHex)
}

func verifyDeliverySignature(keyHex string, body []byte, sigHex string) bool {
	digest := sha256.Sum256(body)
	return verifySignature(keyHex, "ovumcy/v2/epoch-delivery-sig", digest[:], sigHex)
}

func verifySignature(keyHex, label string, message []byte, sigHex string) bool {
	if !isHex(sigHex, signatureBytes) || !usableSigningKey(keyHex) {
		return false
	}
	key, keyErr := hex.DecodeString(keyHex)
	sig, sigErr := hex.DecodeString(sigHex)
	return keyErr == nil && sigErr == nil && ed25519.Verify(key, append([]byte(label), message...), sig)
}
