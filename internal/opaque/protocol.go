package opaque

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
)

// This file is the server's half of RFC 9807 itself. The key stretching is the
// app's, so nothing here runs it.

// serverKeys are the long-term keys of one key set.
type serverKeys struct {
	oprfSeed, private, public []byte
}

// transcriptNames are the values both halves put into the transcript. An empty
// identity means the public key in its place.
type transcriptNames struct {
	context, clientIdentity, serverIdentity []byte
}

// signInRandom is what one KE2 draws. Only tests with published vectors choose it.
type signInRandom struct {
	maskingNonce, serverNonce, keyShareSeed []byte
}

func newSignInRandom() signInRandom {
	return signInRandom{randomBytes(nonceBytes), randomBytes(nonceBytes), randomBytes(scalarBytes)}
}

func randomBytes(size int) []byte {
	out := make([]byte, size)
	_, _ = rand.Read(out) // Never fails: the program ends first.
	return out
}

// signInState is what the server has to know when KE3 arrives.
type signInState struct {
	ke3, sessionKey []byte
}

// evaluate is BlindEvaluate under the key that belongs to credentialIdentifier.
func (k serverKeys) evaluate(credentialIdentifier []byte, request []byte) ([]byte, error) {
	if len(credentialIdentifier) > maxPrefixed {
		return nil, ErrMessage
	}
	blinded, err := decodePoint(request)
	if err != nil {
		return nil, err
	}
	seed := expand(k.oprfSeed, string(credentialIdentifier)+"OprfKey", scalarBytes)
	key, _, err := deriveKeyPair(seed, infoOPRFKey)
	if err != nil {
		return nil, err // codecov:ignore -- see deriveKeyPair.
	}
	return multiply(key, blinded)
}

// answerRegistration is CreateRegistrationResponse (section 5.2.2).
func (k serverKeys) answerRegistration(credentialIdentifier, request []byte) ([]byte, error) {
	evaluated, err := k.evaluate(credentialIdentifier, request)
	if err != nil {
		return nil, err
	}
	return append(evaluated, k.public...), nil
}

// checkRecord refuses a record that could never be used to sign in.
func checkRecord(record []byte) error {
	if len(record) != recordBytes {
		return ErrMessage
	}
	_, err := decodePoint(record[:pointBytes])
	return err
}

// answerSignIn is GenerateKE2 (section 6.2.2).
func (k serverKeys) answerSignIn(names transcriptNames, credentialIdentifier, record, ke1 []byte, random signInRandom) ([]byte, signInState, error) {
	if len(ke1) != ke1Bytes {
		return nil, signInState{}, ErrMessage
	}
	if len(record) != recordBytes {
		return nil, signInState{}, ErrMessage
	}
	clientKey, err := decodePoint(record[:pointBytes])
	if err != nil {
		return nil, signInState{}, err
	}
	clientShare, err := decodePoint(ke1[pointBytes+nonceBytes:])
	if err != nil {
		return nil, signInState{}, err
	}
	evaluated, err := k.evaluate(credentialIdentifier, ke1[:pointBytes])
	if err != nil {
		return nil, signInState{}, err
	}
	sharePrivate, sharePublic, err := deriveKeyPair(random.keyShareSeed, infoDHKey)
	if err != nil {
		return nil, signInState{}, err // codecov:ignore -- see deriveKeyPair.
	}

	maskingKey := record[pointBytes : pointBytes+hashBytes]
	masked := expand(maskingKey, string(random.maskingNonce)+"CredentialResponsePad", pointBytes+envelopeBytes)
	subtle.XORBytes(masked, masked, append(append([]byte{}, k.public...), record[pointBytes+hashBytes:]...))

	ke2 := make([]byte, 0, ke2Bytes)
	for _, part := range [][]byte{evaluated, random.maskingNonce, masked, random.serverNonce, sharePublic} {
		ke2 = append(ke2, part...)
	}

	preamble, err := names.preamble(record[:pointBytes], k.public, ke1, ke2)
	if err != nil {
		return nil, signInState{}, err
	}
	first, err1 := multiply(sharePrivate, clientShare)
	second, err2 := multiply(k.private, clientShare)
	third, err3 := multiply(sharePrivate, clientKey)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, signInState{}, ErrMessage // codecov:ignore -- the group has prime order: only a zero scalar gives the identity, and multiply has its own test.
	}
	secret := extract(append(append(first, second...), third...))
	transcript := sha256.Sum256(preamble)
	handshake := expandLabel(secret, "HandshakeSecret", transcript[:])
	serverMAC := mac(expandLabel(handshake, "ServerMAC", nil), transcript[:])
	withMAC := sha256.Sum256(append(preamble, serverMAC...))
	return append(ke2, serverMAC...), signInState{
		ke3:        mac(expandLabel(handshake, "ClientMAC", nil), withMAC[:]),
		sessionKey: expandLabel(secret, "SessionKey", transcript[:]),
	}, nil
}

// preamble is Preamble of section 6.4.2.1.
func (n transcriptNames) preamble(clientPublic, serverPublic, ke1, ke2WithoutMAC []byte) ([]byte, error) {
	clientIdentity, serverIdentity := n.clientIdentity, n.serverIdentity
	if len(clientIdentity) == 0 {
		clientIdentity = clientPublic
	}
	if len(serverIdentity) == 0 {
		serverIdentity = serverPublic
	}
	out, err := appendPrefixed([]byte("OPAQUEv1-"), n.context)
	if err != nil {
		return nil, err
	}
	if out, err = appendPrefixed(out, clientIdentity); err != nil {
		return nil, err
	}
	out = append(out, ke1...)
	if out, err = appendPrefixed(out, serverIdentity); err != nil {
		return nil, err
	}
	return append(out, ke2WithoutMAC...), nil
}
