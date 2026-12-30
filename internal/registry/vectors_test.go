package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

// testdata/crypto-vectors.v2.json is an unchanged copy of
// docs/security/test-vectors/crypto-vectors.v2.json in ovumcy-app, which
// generates it from the app's own code. The README beside the original says
// what a reader checks for each kind.

type vector map[string]any

func (v vector) text(key string) string {
	text, _ := v[key].(string)
	return text
}

func (v vector) bytes(t *testing.T, key string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(v.text(key))
	if err != nil {
		t.Fatalf("%s: %s is not hex", v.text("id"), key)
	}
	return raw
}

func loadVectors(t *testing.T) (vectors, negative []vector) {
	t.Helper()
	raw, err := os.ReadFile("testdata/crypto-vectors.v2.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var file struct{ Vectors, Negative []vector }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	return file.Vectors, file.Negative
}

func countKinds(vectors []vector) map[string]int {
	counts := map[string]int{}
	for _, v := range vectors {
		counts[v.text("kind")]++
	}
	return counts
}

func byID(vectors []vector) map[string]vector {
	index := map[string]vector{}
	for _, v := range vectors {
		index[v.text("id")] = v
	}
	return index
}

// signed is a vector's entry or delivery as it travels.
func (v vector) signed() Signed {
	return Signed{Body: []byte(v.text("bodyUtf8")), Sig: v.text("signatureHex"), Cosig: v.text("cosignatureHex")}
}

// The file must hold no kind that no test here reads.
func TestVectorFileHoldsTheKindsReadHere(t *testing.T) {
	vectors, negative := loadVectors(t)
	if got, want := countKinds(vectors), (map[string]int{
		"recovery_keys": 2, "device_keys": 2, "epoch_keys": 1, "device_label": 3, "registry_entry": 4,
		"registry_late_entry": 4, "epoch_delivery": 4, "package_replacement": 1, "backup_envelope": 2,
	}); !maps.Equal(got, want) {
		t.Errorf("vectors: got %v, want %v", got, want)
	}
	if got, want := countKinds(negative), (map[string]int{
		"epoch_delivery_open": 15, "epoch_delivery_key": 2, "signature": 7, "sealing_key": 5, "device_label_open": 5,
		"registry_chain": 47, "signed_body": 59, "signed_object": 5, "backup_envelope": 38, "package_replacement_signature": 7,
	}); !maps.Equal(got, want) {
		t.Errorf("negative cases: got %v, want %v", got, want)
	}
}

// vectorChain checks the named entries as one chain. The file does not hold the
// predecessors of a late entry, so the first of those is taken as it is.
func vectorChain(t *testing.T, vectors []vector, ids ...string) *Chain {
	t.Helper()
	chain, err := Restore(nil)
	if err != nil {
		t.Fatalf("empty chain: %v", err)
	}
	index := byID(vectors)
	for at, id := range ids {
		v, ok := index[id]
		if !ok {
			t.Fatalf("the file holds no %s", id)
		}
		if at == 0 && v.text("kind") == "registry_late_entry" {
			chain = chainFrom(t, v.signed().Body)
		} else if _, err := chain.Append(v.signed()); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if newest, _ := chain.Newest(); newest.HashHex() != v.text("entryHashHex") {
			t.Fatalf("%s: another entry hash", id)
		}
	}
	return chain
}

// The entries of each kind form one chain: from the first entry to a removal,
// and across the start of the last places.
func TestVectorEntriesFormAChain(t *testing.T) {
	vectors, _ := loadVectors(t)
	for _, kind := range []string{"registry_entry", "registry_late_entry"} {
		var ids []string
		for _, v := range vectors {
			if v.text("kind") == kind {
				ids = append(ids, v.text("id"))
			}
		}
		vectorChain(t, vectors, ids...)
	}
}

// ruleErrors gives the app's name of each rule the error of this package.
var ruleErrors = map[string]error{
	"scope":          ErrScope,
	"sequence":       ErrSequence,
	"genesis":        ErrGenesis,
	"signer":         ErrSigner,
	"signature":      ErrSignature,
	"cosignature":    ErrCosignature,
	"unusable_key":   ErrUnusableKey,
	"devices":        ErrDevices,
	"last_places":    ErrLastPlaces,
	"known_device":   ErrKnownDevice,
	"recovery_keys":  ErrRecoveryKeys,
	"known_recovery": ErrKnownRecovery,
	"epoch":          ErrEpoch,
	"epoch_key":      ErrEpochKey,
	"no_change":      ErrNoChange,
}

func TestVectorsRefuseEveryBadEntryByTheAppsRule(t *testing.T) {
	vectors, negative := loadVectors(t)
	seen := map[string]bool{}
	for _, n := range negative {
		if n.text("kind") != "registry_chain" {
			continue
		}
		want, known := ruleErrors[n.text("rule")]
		if !known {
			t.Fatalf("%s: unknown rule %q", n.text("id"), n.text("rule"))
		}
		seen[n.text("rule")] = true
		var after []string
		for _, id := range n["after"].([]any) {
			after = append(after, id.(string))
		}
		if _, err := vectorChain(t, vectors, after...).Append(n.signed()); !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", n.text("id"), err, want)
		}
	}
	if len(seen) != len(ruleErrors) {
		t.Errorf("the file breaks %d rules, want %d", len(seen), len(ruleErrors))
	}
}

func TestVectorsRefuseEveryBadObject(t *testing.T) {
	_, negative := loadVectors(t)
	for _, n := range negative {
		if n.text("kind") != "signed_object" {
			continue
		}
		var signed Signed
		if err := json.Unmarshal([]byte(n.text("objectUtf8")), &signed); err != nil {
			t.Fatalf("%s: decode: %v", n.text("id"), err)
		}
		if _, err := vectorChain(t, nil).Append(signed); n.text("reason") != "malformed" || !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v, want %s", n.text("id"), err, n.text("reason"))
		}
	}
}

// A server sees the length of a sealed name and nothing else, so an entry with
// a name that does not open stays valid.
func TestVectorLabelsFitAnEntry(t *testing.T) {
	vectors, negative := loadVectors(t)
	for _, v := range slices.Concat(vectors, negative) {
		if kind := v.text("kind"); kind != "device_label" && kind != "device_label_open" {
			continue
		}
		label, err := base64.StdEncoding.DecodeString(v.text("labelCt"))
		if err != nil {
			t.Fatalf("%s: %v", v.text("id"), err)
		}
		phrase, device := newKeyPair(t), newKeyPair(t)
		first := genesisOf(phrase, device)
		first.Devices[0].LabelCT = label
		if _, err := vectorChain(t, nil).Append(signEntry(t, first, phrase, nil)); err != nil {
			t.Errorf("%s: %v", v.text("id"), err)
		}
	}
}

// publicCheckRefuses marks the bad envelopes that a reader without a key can
// refuse. The others need the epoch key, or what a device has verified before,
// and pass here.
func TestVectorEnvelopesMeetThePublicCheck(t *testing.T) {
	vectors, negative := loadVectors(t)
	newest := vectorKeyEntry(t, vectors)
	check := func(v vector) error {
		envelope := v.bytes(t, "envelopeHex")
		// The server compares the counter with the generation the client declares.
		_, err := VerifyEnvelope(newest, envelope, int64(binary.BigEndian.Uint64(envelope[counterOffset:])))
		return err
	}
	good, refused, passed := 0, 0, 0
	for _, v := range vectors {
		if v.text("kind") != "backup_envelope" {
			continue
		}
		good++
		if err := check(v); err != nil {
			t.Errorf("%s: %v", v.text("id"), err)
		}
	}
	for _, n := range negative {
		if n.text("kind") != "backup_envelope" {
			continue
		}
		want, marked := n["publicCheckRefuses"].(bool)
		if !marked {
			t.Fatalf("%s: publicCheckRefuses is missing", n.text("id"))
		}
		if want {
			refused++
		} else {
			passed++
		}
		if err := check(n); (err != nil) != want {
			t.Errorf("%s: got %v, want a refusal: %t", n.text("id"), err, want)
		}
	}
	if good != 2 || refused != 24 || passed != 14 {
		t.Fatalf("the file holds %d good, %d refused and %d passing envelopes, want 2, 24 and 14", good, refused, passed)
	}
}

// vectorKeyEntry returns the entry that the file's deliveries and envelopes
// belong to.
func vectorKeyEntry(t *testing.T, vectors []vector) Entry {
	t.Helper()
	newest, _ := vectorChain(t, vectors, "registry-genesis", "registry-device-added", "registry-phrase-changed").Newest()
	return newest
}

func TestVectorKeysAndTags(t *testing.T) {
	vectors, _ := loadVectors(t)
	derive := func(secret, salt []byte, info string) []byte {
		key, err := hkdf.Key(sha256.New, secret, salt, info, 32)
		if err != nil {
			t.Fatalf("hkdf: %v", err)
		}
		return key
	}
	for _, v := range vectors {
		id := v.text("id")
		switch v.text("kind") {
		case "epoch_keys":
			secret, scope := v.bytes(t, "epochKeyHex"), v.bytes(t, "scopeIdHex")
			if !bytes.Equal(derive(secret, scope, v.text("blobInfoUtf8")), v.bytes(t, "blobKeyHex")) ||
				!bytes.Equal(derive(secret, scope, v.text("deviceLabelInfoUtf8")), v.bytes(t, "deviceLabelKeyHex")) ||
				!bytes.Equal(derive(secret, scope, string(v.bytes(t, "epochKeyCommitInfoHex"))), v.bytes(t, "epochKeyCommitHex")) {
				t.Errorf("%s: another subkey", id)
			}
			continue
		case "recovery_keys":
			seed, err := pbkdf2.Key(sha512.New, v.text("phrase"), []byte("mnemonic"), 2048, 64)
			if err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			salt := []byte(v.text("saltUtf8"))
			if !bytes.Equal(seed, v.bytes(t, "bip39SeedHex")) ||
				!bytes.Equal(derive(seed, salt, v.text("signingInfoUtf8")), v.bytes(t, "signingSeedHex")) ||
				!bytes.Equal(derive(seed, salt, v.text("kemInfoUtf8")), v.bytes(t, "kemSeedHex")) {
				t.Errorf("%s: another seed", id)
			}
			if RecoveryKeyID(v.bytes(t, "kemPublicKeyHex")) != v.text("recoveryKeyIdHex") {
				t.Errorf("%s: another recovery key id", id)
			}
		case "device_keys":
		default:
			continue
		}
		public, _ := ed25519.NewKeyFromSeed(v.bytes(t, "signingSeedHex")).Public().(ed25519.PublicKey)
		if hex.EncodeToString(public) != v.text("signingPublicKeyHex") || !usableSigningKey(v.text("signingPublicKeyHex")) {
			t.Errorf("%s: another or a refused signing key", id)
		}
		private, err := hpke.MLKEM768X25519().NewPrivateKey(v.bytes(t, "kemSeedHex"))
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if !bytes.Equal(private.PublicKey().Bytes(), v.bytes(t, "kemPublicKeyHex")) || !usableSealingKey(v.bytes(t, "kemPublicKeyHex")) {
			t.Errorf("%s: another or a refused sealing key", id)
		}
	}
}

func TestVectorsRefuseEveryBadSignature(t *testing.T) {
	_, negative := loadVectors(t)
	for _, n := range negative {
		if n.text("kind") != "signature" {
			continue
		}
		// The message in the file starts with its label.
		if verifySignature(n.text("publicKeyHex"), "", n.bytes(t, "messageHex"), n.text("signatureHex")) {
			t.Errorf("%s is accepted", n.text("id"))
		}
	}
}

func TestVectorPackageReplacementFitsOnlyWhatItWasSignedFor(t *testing.T) {
	vectors, negative := loadVectors(t)
	newest, index := vectorKeyEntry(t, vectors), byID(vectors)
	v := index["package-replacement"]
	next := index[v.text("newPackage")].signed()
	delivery, err := VerifyDelivery(newest, next)
	if err != nil || delivery.RecipientID != Recovery {
		t.Fatalf("the new package: %v", err)
	}
	replaces := PackageHashHex([]byte(index[v.text("storedPackage")].text("bodyUtf8")))
	if replaces != v.text("replacesHex") || newest.HashHex() != v.text("entryHashHex") {
		t.Fatal("another stored package or entry")
	}
	verify := func(senderID, replaces, sig string) error {
		return VerifyPackageReplacement(newest, senderID, replaces, next.Body, sig)
	}
	sig := v.text("signatureHex")
	if err := verify(delivery.SenderID, replaces, sig); err != nil {
		t.Fatalf("the replacement is refused: %v", err)
	}

	refused := 0
	for _, n := range negative {
		if n.text("kind") != "package_replacement_signature" || n.text("against") != v.text("id") {
			continue
		}
		refused++
		if err := verify(delivery.SenderID, replaces, n.text("signatureHex")); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: got %v, want %v", n.text("id"), err, ErrSignature)
		}
	}
	if refused != 7 {
		t.Errorf("the file holds %d refused signatures, want 7", refused)
	}
	if err := verify(strings.Repeat("0", 2*idBytes), replaces, sig); !errors.Is(err, ErrSigner) {
		t.Errorf("a sender that is not listed: %v", err)
	}
	for _, malformed := range []string{"", replaces[2:], replaces + "00", "zz" + replaces[2:]} {
		if err := verify(delivery.SenderID, malformed, sig); !errors.Is(err, ErrMalformed) {
			t.Errorf("replaces %q: %v", malformed, err)
		}
	}
}

func TestVectorsRefuseEveryBadSealingKey(t *testing.T) {
	_, negative := loadVectors(t)
	for _, n := range negative {
		if n.text("kind") != "sealing_key" {
			continue
		}
		key := n.bytes(t, "kemPublicKeyHex")
		if len(key) != sealingKeyBytes {
			t.Fatalf("%s: %d bytes", n.text("id"), len(key))
		}
		if usableSealingKey(key) {
			t.Errorf("%s is accepted", n.text("id"))
		}
	}
}

func TestVectorsRefuseEveryBadBody(t *testing.T) {
	vectors, negative := loadVectors(t)
	index := byID(vectors)
	reasons := map[string]error{"malformed": ErrMalformed, "unsupported": ErrUnsupported}
	parse := func(kind string, body []byte) error {
		if kind == "registry_entry" {
			// No signature fits a changed body; its form alone counts here.
			_, err := readSigned(Signed{Body: body, Sig: strings.Repeat("0", 2*signatureBytes)})
			return err
		}
		_, err := ParseDelivery(body)
		return err
	}
	for _, n := range negative {
		if n.text("kind") != "signed_body" {
			continue
		}
		want, known := reasons[n.text("reason")]
		if !known {
			t.Fatalf("%s: unknown reason %q", n.text("id"), n.text("reason"))
		}
		against := index[n.text("against")]
		original := against.text("bodyUtf8")
		if !strings.Contains(original, n.text("find")) {
			t.Fatalf("%s: nothing to replace", n.text("id"))
		}
		if err := parse(against.text("kind"), []byte(original)); err != nil {
			t.Fatalf("%s: the unchanged body is refused: %v", n.text("id"), err)
		}
		changed := strings.Replace(original, n.text("find"), n.text("replace"), 1)
		if err := parse(against.text("kind"), []byte(changed)); !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", n.text("id"), err, want)
		}
	}
}

// The server never opens a delivery. These cases show that what it stores is
// what the app's format says: a standard library reader opens it, and only
// under the values it was sealed for. A delivery of a key that the entry does
// not commit to passes: only who opens it can tell.
func TestVectorDeliveriesOpenOnlyAsSealed(t *testing.T) {
	vectors, negative := loadVectors(t)
	newest := vectorKeyEntry(t, vectors)
	for _, v := range slices.Concat(vectors, negative) {
		wrongKey := v.text("kind") == "epoch_delivery_key"
		if v.text("kind") != "epoch_delivery" && !wrongKey {
			continue
		}
		delivery, err := VerifyDelivery(newest, v.signed())
		if err != nil {
			t.Fatalf("%s: %v", v.text("id"), err)
		}
		scope, err := hex.DecodeString(delivery.ScopeID)
		if err != nil {
			t.Fatalf("%s: scope: %v", v.text("id"), err)
		}
		info := deliveryInfo(t, scope, delivery.Epoch, delivery.RecipientID)
		if !bytes.Equal(info, v.bytes(t, "infoHex")) {
			t.Fatalf("%s: another info", v.text("id"))
		}
		key, err := openDelivery(v.bytes(t, "recipientKemSeedHex"), info, v.bytes(t, "aadHex"), delivery.Enc, delivery.CT)
		if err != nil || !bytes.Equal(key, v.bytes(t, "epochKeyHex")) {
			t.Fatalf("%s: does not open: %v", v.text("id"), err)
		}
		commitInfo := binary.BigEndian.AppendUint32([]byte("ovumcy/v2/epoch-key-commit"), delivery.Epoch)
		commitment, err := hkdf.Key(sha256.New, key, scope, string(commitInfo), commitmentBytes)
		if err != nil {
			t.Fatalf("%s: commitment: %v", v.text("id"), err)
		}
		if fits := hex.EncodeToString(commitment) == newest.EpochKeyCommit; fits == wrongKey {
			t.Errorf("%s: the key fits the entry: %t", v.text("id"), fits)
		}
	}

	index := byID(vectors)
	for _, n := range negative {
		if n.text("kind") != "epoch_delivery_open" {
			continue
		}
		v := index[n.text("against")]
		delivery, err := ParseDelivery([]byte(v.text("bodyUtf8")))
		if err != nil {
			t.Fatalf("%s: %v", n.text("id"), err)
		}
		raw, _ := n["change"].(map[string]any)
		change := vector(raw)
		if _, ok := change["kemSuite"]; ok {
			delivery.KEMSuite = 2
			if delivery.wellFormed() {
				t.Errorf("%s: an unknown suite is accepted", n.text("id"))
			}
			continue
		}
		seed, scope, aad := v.bytes(t, "recipientKemSeedHex"), mustHex(t, delivery.ScopeID), v.bytes(t, "aadHex")
		if change.text("recipientKemSeedHex") != "" {
			seed = change.bytes(t, "recipientKemSeedHex")
		}
		if change.text("scopeIdHex") != "" {
			scope = change.bytes(t, "scopeIdHex")
		}
		if change.text("registryHashHex") != "" {
			aad = change.bytes(t, "registryHashHex")
		}
		if epoch, ok := change["epoch"].(float64); ok {
			delivery.Epoch = uint32(epoch)
		}
		if change.text("recipientId") != "" {
			delivery.RecipientID = change.text("recipientId")
		}
		if edit, ok := n["edit"].(map[string]any); ok {
			part := &delivery.Enc
			if edit["part"] == "ct" {
				part = &delivery.CT
			}
			if index, ok := edit["index"].(float64); ok {
				(*part)[int(index)] ^= 1
			} else {
				*part = (*part)[:len(*part)-1]
			}
		}
		info := deliveryInfo(t, scope, delivery.Epoch, delivery.RecipientID)
		if _, err := openDelivery(seed, info, aad, delivery.Enc, delivery.CT); err == nil {
			t.Errorf("%s opens", n.text("id"))
		}
	}
}

func deliveryInfo(t *testing.T, scope []byte, epoch uint32, recipient string) []byte {
	t.Helper()
	bound := binary.BigEndian.AppendUint32(bytes.Clone(scope), epoch)
	if recipient == Recovery {
		return append([]byte("ovumcy/v2/recovery-package"), bound...)
	}
	return append(append([]byte("ovumcy/v2/epoch-delivery"), bound...), mustHex(t, recipient)...)
}

func openDelivery(seed, info, aad, enc, ct []byte) ([]byte, error) {
	private, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	recipient, err := hpke.NewRecipient(enc, private, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info)
	if err != nil {
		return nil, err
	}
	return recipient.Open(aad, ct)
}

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return raw
}
