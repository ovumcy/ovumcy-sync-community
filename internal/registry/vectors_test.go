package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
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

// The three registry entries of the file form one chain: a first entry, a
// second device and a phrase change.
func TestVectorEntriesFormAChain(t *testing.T) {
	vectors, _ := loadVectors(t)
	newest := newestVectorEntry(t, vectors)
	deliveries := 0
	for _, v := range vectors {
		if v.text("kind") != "epoch_delivery" {
			continue
		}
		deliveries++
		if _, err := VerifyDelivery(newest, Signed{Body: []byte(v.text("bodyUtf8")), Sig: v.text("signatureHex")}); err != nil {
			t.Fatalf("%s: %v", v.text("id"), err)
		}
	}
	if deliveries != 3 {
		t.Fatalf("the file holds %d deliveries, want 3", deliveries)
	}
}

// newestVectorEntry checks the file's entries as one chain and returns the last.
func newestVectorEntry(t *testing.T, vectors []vector) Entry {
	t.Helper()
	chain, err := Restore(nil)
	if err != nil {
		t.Fatalf("empty chain: %v", err)
	}
	entries := 0
	for _, v := range vectors {
		if v.text("kind") != "registry_entry" {
			continue
		}
		entries++
		entry, err := chain.Append(Signed{
			Body: []byte(v.text("bodyUtf8")), Sig: v.text("signatureHex"), Cosig: v.text("cosignatureHex"),
		})
		if err != nil {
			t.Fatalf("%s: %v", v.text("id"), err)
		}
		if entry.HashHex() != v.text("entryHashHex") {
			t.Fatalf("%s: another entry hash", v.text("id"))
		}
	}
	if entries != 3 {
		t.Fatalf("the file holds %d entries, want 3", entries)
	}

	newest, _ := chain.Newest()
	return newest
}

// refusedByTheChainHere name a registry entry above the newest of the file. The
// file leaves them to a device; this server holds the chain and refuses them.
var refusedByTheChainHere = []string{"backup-registry-seq-2-to-53", "backup-later-registry-entry"}

// publicCheckRefuses marks the bad envelopes that a reader without a key can
// refuse. The others need the epoch key, or what a device has verified before,
// and pass here, refusedByTheChainHere aside.
func TestVectorEnvelopesMeetThePublicCheck(t *testing.T) {
	vectors, negative := loadVectors(t)
	newest := newestVectorEntry(t, vectors)
	check := func(v vector) error {
		envelope := v.bytes(t, "envelopeHex")
		// The server compares the counter with the generation the client declares.
		return VerifyEnvelope(newest, envelope, int64(binary.BigEndian.Uint64(envelope[counterOffset:])))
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
		if slices.Contains(refusedByTheChainHere, n.text("id")) {
			if err := check(n); want || !errors.Is(err, ErrEnvelopeState) {
				t.Errorf("%s: got %v (marked %t), want ErrEnvelopeState", n.text("id"), err, want)
			}
			passed++
			continue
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
	if good != 2 || refused != 22 || passed != 16 {
		t.Fatalf("the file holds %d good, %d refused and %d passing envelopes, want 2, 22 and 16", good, refused, passed)
	}
}

func TestVectorKeysAndTags(t *testing.T) {
	vectors, _ := loadVectors(t)
	if counts := countKinds(vectors); counts["recovery_keys"] != 2 || counts["device_keys"] != 2 || counts["epoch_keys"] != 1 {
		t.Fatalf("unexpected vectors: %v", counts)
	}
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
				!bytes.Equal(derive(secret, scope, v.text("deviceLabelInfoUtf8")), v.bytes(t, "deviceLabelKeyHex")) {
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
	if countKinds(negative)["signature"] != 7 {
		t.Fatalf("unexpected cases: %v", countKinds(negative))
	}
	for _, n := range negative {
		if n.text("kind") != "signature" {
			continue
		}
		// The message is label and digest together; the split point is the label's length.
		message := n.bytes(t, "messageHex")
		label, digest := message[:len(message)-sha256.Size], message[len(message)-sha256.Size:]
		if verifySignature(n.text("publicKeyHex"), string(label), [sha256.Size]byte(digest), n.text("signatureHex")) {
			t.Errorf("%s is accepted", n.text("id"))
		}
	}
}

func TestVectorsRefuseEverySealingKeyInASecondSpelling(t *testing.T) {
	_, negative := loadVectors(t)
	if countKinds(negative)["sealing_key"] != 2 {
		t.Fatalf("unexpected cases: %v", countKinds(negative))
	}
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
	if countKinds(negative)["signed_body"] != 39 {
		t.Fatalf("unexpected cases: %v", countKinds(negative))
	}
	byID := map[string]vector{}
	for _, v := range vectors {
		byID[v.text("id")] = v
	}
	parse := func(kind string, body []byte) error {
		if kind == "registry_entry" {
			_, err := ParseEntry(body)
			return err
		}
		_, err := ParseDelivery(body)
		return err
	}
	for _, n := range negative {
		if n.text("kind") != "signed_body" {
			continue
		}
		against := byID[n.text("against")]
		original := against.text("bodyUtf8")
		if !strings.Contains(original, n.text("find")) {
			t.Fatalf("%s: nothing to replace", n.text("id"))
		}
		if err := parse(against.text("kind"), []byte(original)); err != nil {
			t.Fatalf("%s: the unchanged body is refused: %v", n.text("id"), err)
		}
		changed := strings.Replace(original, n.text("find"), n.text("replace"), 1)
		if parse(against.text("kind"), []byte(changed)) == nil {
			t.Errorf("%s is accepted", n.text("id"))
		}
	}
}

// The server never opens a delivery. These cases show that what it stores is
// what the app's format says: a standard library reader opens it, and only
// under the values it was sealed for.
func TestVectorDeliveriesOpenOnlyAsSealed(t *testing.T) {
	vectors, negative := loadVectors(t)
	byID := map[string]vector{}
	for _, v := range vectors {
		if v.text("kind") != "epoch_delivery" {
			continue
		}
		byID[v.text("id")] = v
		delivery, err := ParseDelivery([]byte(v.text("bodyUtf8")))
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
	}

	refused := 0
	for _, n := range negative {
		if n.text("kind") != "epoch_delivery_open" {
			continue
		}
		refused++
		v := byID[n.text("against")]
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
	if len(byID) != 3 || refused != 15 {
		t.Fatalf("the file holds %d deliveries and %d cases, want 3 and 15", len(byID), refused)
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
