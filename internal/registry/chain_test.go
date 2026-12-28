package registry

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// keyPair is one signing key with a sealing key: a device's or a phrase's.
type keyPair struct {
	id    string
	sign  ed25519.PrivateKey
	sigPK string
	kemPK []byte
}

func newKeyPair(t *testing.T) keyPair {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("signing key: %v", err)
	}
	lattice, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("ml-kem key: %v", err)
	}
	curve, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("x25519 key: %v", err)
	}
	id := make([]byte, idBytes)
	if _, err := rand.Read(id); err != nil {
		t.Fatalf("id: %v", err)
	}
	return keyPair{
		id:    hex.EncodeToString(id),
		sign:  private,
		sigPK: hex.EncodeToString(public),
		kemPK: append(lattice.EncapsulationKey().Bytes(), curve.PublicKey().Bytes()...),
	}
}

func (k keyPair) device(label string) Device {
	return Device{
		DeviceID: k.id, SigPK: k.sigPK, KEMSuite: 1, KEMPK: k.kemPK,
		LabelCT: []byte(label + strings.Repeat("-", labelBytes-len(label))),
	}
}

func genesisOf(phrase, device keyPair) EntryBody {
	return EntryBody{
		Format: 1, ScopeID: strings.Repeat("5c", idBytes), Seq: 0, Prev: strings.Repeat("0", 64), Epoch: 1,
		EpochKeyCommit: commitmentOf(1), MinProtocol: 2,
		RecoverySigPK: phrase.sigPK, RecoveryKEMSuite: 1, RecoveryKEMPK: phrase.kemPK,
		Devices: []Device{device.device("first")}, Signer: Recovery,
	}
}

// commitmentOf stands for the commitment to the key of an epoch, which a server
// cannot check.
func commitmentOf(epoch uint32) string {
	return fmt.Sprintf("%064x", epoch)
}

func startEpoch(next *EntryBody) {
	next.Epoch++
	next.EpochKeyCommit = commitmentOf(next.Epoch)
}

func encode(t *testing.T, value any) []byte {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode body: %v", err)
	}
	return body
}

func signEntry(t *testing.T, body EntryBody, signer keyPair, cosigner *keyPair) Signed {
	t.Helper()
	encoded := encode(t, body)
	hash := entryHash(encoded)
	message := append([]byte("ovumcy/v2/registry-sig"), hash[:]...)
	signed := Signed{Body: encoded, Sig: hex.EncodeToString(ed25519.Sign(signer.sign, message))}
	if cosigner != nil {
		signed.Cosig = hex.EncodeToString(ed25519.Sign(cosigner.sign, message))
	}
	return signed
}

// successor copies the newest entry into an unchanged next one signed by
// signer; the caller edits it.
func successor(t *testing.T, chain *Chain, signer string) EntryBody {
	t.Helper()
	newest, ok := chain.Newest()
	if !ok {
		t.Fatal("chain is empty")
	}
	next := newest.EntryBody
	next.Seq++
	next.Prev = newest.HashHex()
	next.Signer = signer
	next.Cosigner = nil
	next.Devices = slices.Clone(next.Devices)
	return next
}

func mustAppend(t *testing.T, chain *Chain, signed Signed) Entry {
	t.Helper()
	entry, err := chain.Append(signed)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	return entry
}

func cosignedByRecovery() *string {
	name := Recovery
	return &name
}

// household is a chain with devices a and b listed and c revoked, in epoch 2.
type household struct {
	phrase, a, b, c keyPair
	chain           *Chain
	stored          [][]byte
}

func newHousehold(t *testing.T) household {
	t.Helper()
	h := household{phrase: newKeyPair(t), a: newKeyPair(t), b: newKeyPair(t), c: newKeyPair(t)}
	chain, err := Restore(nil)
	if err != nil {
		t.Fatalf("empty chain: %v", err)
	}
	h.chain = chain
	add := func(signed Signed) {
		mustAppend(t, chain, signed)
		h.stored = append(h.stored, signed.Body)
	}
	add(signEntry(t, genesisOf(h.phrase, h.a), h.phrase, nil))

	next := successor(t, chain, h.a.id)
	next.Devices = append(next.Devices, h.b.device("second"))
	add(signEntry(t, next, h.a, nil))

	next = successor(t, chain, Recovery)
	next.Devices = append(next.Devices, h.c.device("third"))
	add(signEntry(t, next, h.phrase, nil))

	next = successor(t, chain, h.b.id)
	next.Devices = next.Devices[:2]
	startEpoch(&next)
	add(signEntry(t, next, h.b, nil))
	return h
}

func TestChainAcceptsEveryChangeTheRulesAllow(t *testing.T) {
	h := newHousehold(t)
	newPhrase, d := newKeyPair(t), newKeyPair(t)

	relabel := successor(t, h.chain, h.a.id)
	relabel.Devices[1] = h.b.device("renamed")
	mustAppend(t, h.chain, signEntry(t, relabel, h.a, nil))

	epochOnly := successor(t, h.chain, h.a.id)
	startEpoch(&epochOnly)
	mustAppend(t, h.chain, signEntry(t, epochOnly, h.a, nil))

	phraseChange := successor(t, h.chain, h.a.id)
	phraseChange.RecoverySigPK, phraseChange.RecoveryKEMPK = newPhrase.sigPK, newPhrase.kemPK
	startEpoch(&phraseChange)
	phraseChange.Cosigner = cosignedByRecovery()
	mustAppend(t, h.chain, signEntry(t, phraseChange, h.a, &newPhrase))

	// A device that joins with the phrase adds itself and removes the others.
	takeOver := successor(t, h.chain, Recovery)
	takeOver.Devices = []Device{d.device("fourth")}
	startEpoch(&takeOver)
	entry := mustAppend(t, h.chain, signEntry(t, takeOver, newPhrase, nil))

	if entry.Seq != 7 || entry.Epoch != 5 || len(entry.Devices) != 1 {
		t.Fatalf("newest entry seq %d epoch %d devices %d", entry.Seq, entry.Epoch, len(entry.Devices))
	}
}

func TestChainRefusesEachBrokenRule(t *testing.T) {
	h := newHousehold(t)
	stranger, newPhrase := newKeyPair(t), newKeyPair(t)
	smallOrder := "01" + strings.Repeat("0", 62)

	for _, tc := range []struct {
		name string
		// signer signs, named unless the edit names another; a by default.
		signer   *keyPair
		cosigner *keyPair
		edit     func(next *EntryBody)
		want     error
	}{
		{name: "another scope", want: ErrScope, edit: func(n *EntryBody) { n.ScopeID = strings.Repeat("ab", idBytes) }},
		{name: "wrong prev", want: ErrSequence, edit: func(n *EntryBody) { n.Prev = strings.Repeat("ab", 32) }},
		{name: "gap in seq", want: ErrSequence, edit: func(n *EntryBody) { n.Seq++ }},
		{name: "seq repeated", want: ErrSequence, edit: func(n *EntryBody) { n.Seq-- }},
		{name: "seq past the longest chain", want: ErrSequence, edit: func(n *EntryBody) { n.Seq = MaxChainEntries }},
		{name: "unlisted signer", signer: &stranger, want: ErrSigner, edit: func(n *EntryBody) { n.Signer = stranger.id }},
		{name: "revoked signer", signer: &h.c, want: ErrSigner, edit: func(n *EntryBody) { n.Signer = h.c.id }},
		{name: "signature by another listed device", signer: &h.b, want: ErrSignature, edit: func(n *EntryBody) { n.Epoch++ }},
		{name: "signed as the phrase by a device", want: ErrSignature, edit: func(n *EntryBody) { n.Signer = Recovery; n.Epoch++ }},
		{name: "signer added by the same entry", signer: &stranger, want: ErrSigner, edit: func(n *EntryBody) {
			n.Signer = stranger.id
			n.Devices = append(n.Devices, stranger.device("x"))
		}},
		{name: "signer removes itself", want: ErrSigner, edit: func(n *EntryBody) { n.Devices = n.Devices[1:]; n.Epoch++ }},
		{name: "nothing changed", want: ErrNoChange, edit: func(*EntryBody) {}},
		{name: "epoch skips one", want: ErrEpoch, edit: func(n *EntryBody) { n.Epoch += 2 }},
		{name: "epoch goes back", want: ErrEpoch, edit: func(n *EntryBody) { n.Epoch-- }},
		{name: "removal without a new epoch", want: ErrEpoch, edit: func(n *EntryBody) { n.Devices = n.Devices[:1] }},
		{name: "commitment changed within the epoch", want: ErrEpochKey, edit: func(n *EntryBody) {
			n.Devices[1] = h.b.device("renamed")
			n.EpochKeyCommit = commitmentOf(9)
		}},
		{name: "commitment kept in a new epoch", want: ErrEpochKey, edit: func(n *EntryBody) { n.Epoch++ }},
		{name: "last device removed", signer: &h.phrase, want: ErrDevices, edit: func(n *EntryBody) {
			n.Signer = Recovery
			n.Devices = []Device{}
			n.Epoch++
		}},
		{name: "devices reordered", want: ErrDevices, edit: func(n *EntryBody) { slices.Reverse(n.Devices); n.Epoch++ }},
		{name: "added device before a listed one", want: ErrDevices, edit: func(n *EntryBody) {
			n.Devices = slices.Insert(n.Devices, 1, stranger.device("x"))
		}},
		{name: "listed device named twice in place of another", want: ErrDevices, edit: func(n *EntryBody) {
			n.Devices = slices.Insert(n.Devices, 1, n.Devices[0])
		}},
		{name: "signing key of a listed device replaced", want: ErrDevices, edit: func(n *EntryBody) { n.Devices[1].SigPK = stranger.sigPK }},
		{name: "sealing key of a listed device replaced", want: ErrDevices, edit: func(n *EntryBody) { n.Devices[1].KEMPK = stranger.kemPK }},
		{name: "revoked id returns", want: ErrKnownDevice, edit: func(n *EntryBody) {
			back := stranger.device("x")
			back.DeviceID = h.c.id
			n.Devices = append(n.Devices, back)
		}},
		{name: "revoked signing key returns", want: ErrKnownDevice, edit: func(n *EntryBody) {
			back := stranger.device("x")
			back.SigPK = h.c.sigPK
			n.Devices = append(n.Devices, back)
		}},
		{name: "revoked sealing key returns", want: ErrKnownDevice, edit: func(n *EntryBody) {
			back := stranger.device("x")
			back.KEMPK = h.c.kemPK
			n.Devices = append(n.Devices, back)
		}},
		{name: "device removed and added at once", want: ErrKnownDevice, edit: func(n *EntryBody) {
			n.Devices = []Device{n.Devices[0], h.b.device("x")}
			n.Devices[1].DeviceID = stranger.id
			n.Epoch++
		}},
		{name: "one device added twice", want: ErrKnownDevice, edit: func(n *EntryBody) {
			n.Devices = append(n.Devices, stranger.device("x"), stranger.device("y"))
		}},
		{name: "added device with a key of the phrase", want: ErrKnownDevice, edit: func(n *EntryBody) {
			posing := stranger.device("x")
			posing.KEMPK = h.phrase.kemPK
			n.Devices = append(n.Devices, posing)
		}},
		{name: "added signing key of small order", want: ErrUnusableKey, edit: func(n *EntryBody) {
			weak := stranger.device("x")
			weak.SigPK = smallOrder
			n.Devices = append(n.Devices, weak)
		}},
		{name: "added sealing key nobody can seal to", want: ErrUnusableKey, edit: func(n *EntryBody) {
			weak := stranger.device("x")
			weak.KEMPK = append(slices.Clone(weak.KEMPK[:mlkemKeyBytes]), make([]byte, 32)...)
			n.Devices = append(n.Devices, weak)
		}},
		// The app looks for a known name in every added device first.
		{name: "unusable key before a known device", want: ErrKnownDevice, edit: func(n *EntryBody) {
			weak := stranger.device("x")
			weak.SigPK = smallOrder
			n.Devices = append(n.Devices, weak, h.c.device("back"))
		}},
		{name: "phrase change without a new epoch", cosigner: &newPhrase, want: ErrEpoch, edit: func(n *EntryBody) {
			n.RecoverySigPK, n.RecoveryKEMPK, n.Cosigner = newPhrase.sigPK, newPhrase.kemPK, cosignedByRecovery()
		}},
		{name: "phrase change that names no cosigner", want: ErrCosignature, edit: func(n *EntryBody) {
			n.RecoverySigPK, n.RecoveryKEMPK = newPhrase.sigPK, newPhrase.kemPK
			n.Epoch++
		}},
		{name: "phrase change without the co-signature", want: ErrCosignature, edit: func(n *EntryBody) {
			n.RecoverySigPK, n.RecoveryKEMPK, n.Cosigner = newPhrase.sigPK, newPhrase.kemPK, cosignedByRecovery()
			n.Epoch++
		}},
		{name: "phrase change co-signed by the old phrase", cosigner: &h.phrase, want: ErrCosignature, edit: func(n *EntryBody) {
			n.RecoverySigPK, n.RecoveryKEMPK, n.Cosigner = newPhrase.sigPK, newPhrase.kemPK, cosignedByRecovery()
			n.Epoch++
		}},
		{name: "cosigner without a phrase change", cosigner: &h.phrase, want: ErrCosignature, edit: func(n *EntryBody) {
			n.Cosigner = cosignedByRecovery()
			n.Epoch++
		}},
		{name: "co-signature the body does not name", cosigner: &h.phrase, want: ErrCosignature, edit: func(n *EntryBody) { n.Epoch++ }},
		{name: "only the recovery signing key changed", cosigner: &newPhrase, want: ErrRecoveryKeys, edit: func(n *EntryBody) {
			n.RecoverySigPK, n.Cosigner = newPhrase.sigPK, cosignedByRecovery()
			n.Epoch++
		}},
		{name: "only the recovery sealing key changed", cosigner: &newPhrase, want: ErrRecoveryKeys, edit: func(n *EntryBody) {
			n.RecoveryKEMPK, n.Cosigner = newPhrase.kemPK, cosignedByRecovery()
			n.Epoch++
		}},
		{name: "recovery signing key of small order", cosigner: &newPhrase, want: ErrUnusableKey, edit: func(n *EntryBody) {
			n.RecoverySigPK, n.RecoveryKEMPK, n.Cosigner = smallOrder, newPhrase.kemPK, cosignedByRecovery()
			n.Epoch++
		}},
		{name: "recovery sealing key nobody can seal to", cosigner: &newPhrase, want: ErrUnusableKey, edit: func(n *EntryBody) {
			unusable := append(slices.Clone(newPhrase.kemPK[:mlkemKeyBytes]), make([]byte, 32)...)
			n.RecoverySigPK, n.RecoveryKEMPK, n.Cosigner = newPhrase.sigPK, unusable, cosignedByRecovery()
			n.Epoch++
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, _ := h.chain.Newest()
			next := successor(t, h.chain, h.a.id)
			tc.edit(&next)
			if !errors.Is(tc.want, ErrEpochKey) {
				next.EpochKeyCommit = commitmentOf(next.Epoch)
			}
			signer := h.a
			if tc.signer != nil {
				signer = *tc.signer
			}
			_, err := h.chain.Append(signEntry(t, next, signer, tc.cosigner))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if after, _ := h.chain.Newest(); after.Hash != before.Hash {
				t.Fatal("a refused entry moved the chain")
			}
		})
	}

	// The refusals left nothing behind: the stranger can still be added.
	next := successor(t, h.chain, h.a.id)
	next.Devices = append(next.Devices, stranger.device("third"))
	mustAppend(t, h.chain, signEntry(t, next, h.a, nil))
}

// A chain that starts late exists in tests only: chainFrom takes an entry
// without its predecessors, which nothing outside them may do.
func chainFrom(t *testing.T, body []byte) *Chain {
	t.Helper()
	entry, err := ParseEntry(body)
	if err != nil {
		t.Fatalf("late entry: %v", err)
	}
	chain := &Chain{known: map[string]struct{}{}}
	chain.advance(entry)
	return chain
}

func TestTheLastPlacesAreKeptForRemovals(t *testing.T) {
	phrase, a, b, added := newKeyPair(t), newKeyPair(t), newKeyPair(t), newKeyPair(t)
	at := func(seq int64) *Chain {
		late := genesisOf(phrase, a)
		late.Seq = seq - 1
		late.Devices = append(late.Devices, b.device("second"))
		return chainFrom(t, encode(t, late))
	}
	rename := func(n *EntryBody) { n.Devices[1] = b.device("renamed") }
	remove := func(n *EntryBody) { n.Devices = n.Devices[:1]; startEpoch(n) }
	for _, tc := range []struct {
		name   string
		seq    int64
		signer keyPair
		edit   func(next *EntryBody)
		want   error
	}{
		{"a device renames in the last ordinary place", 447, a, rename, nil},
		{"a device renames in the first of the last places", 448, a, rename, ErrLastPlaces},
		{"a device renames in the very last place", 511, a, rename, ErrLastPlaces},
		{"a device removes one", 448, a, remove, nil},
		{"a device removes one in the very last place", 511, a, remove, nil},
		{"a device removes one and adds one", 448, a, func(n *EntryBody) {
			remove(n)
			n.Devices = append(n.Devices, added.device("third"))
		}, ErrLastPlaces},
		{"the phrase renames", 511, phrase, rename, nil},
		{"the phrase adds one", 448, phrase, func(n *EntryBody) { n.Devices = append(n.Devices, added.device("third")) }, nil},
		{"anything after the last place", 512, phrase, remove, ErrChainFull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := at(tc.seq)
			signer := tc.signer.id
			if signer == phrase.id {
				signer = Recovery
			}
			next := successor(t, chain, signer)
			tc.edit(&next)
			if _, err := chain.Append(signEntry(t, next, tc.signer, nil)); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestGenesisRules(t *testing.T) {
	phrase, a, b := newKeyPair(t), newKeyPair(t), newKeyPair(t)
	for _, tc := range []struct {
		name   string
		signer keyPair
		edit   func(first *EntryBody)
		want   error
	}{
		{"valid", phrase, func(*EntryBody) {}, nil},
		{"signed by a device", a, func(f *EntryBody) { f.Signer = a.id }, ErrSigner},
		{"signature of another key", a, func(*EntryBody) {}, ErrSignature},
		{"seq other than 0", phrase, func(f *EntryBody) { f.Seq = 1 }, ErrSequence},
		{"prev other than zeros", phrase, func(f *EntryBody) { f.Prev = strings.Repeat("ab", 32) }, ErrSequence},
		{"epoch other than 1", phrase, func(f *EntryBody) { f.Epoch = 2 }, ErrGenesis},
		{"two devices", phrase, func(f *EntryBody) { f.Devices = append(f.Devices, b.device("x")) }, ErrGenesis},
		{"no device", phrase, func(f *EntryBody) { f.Devices = []Device{} }, ErrGenesis},
		{"cosigner", phrase, func(f *EntryBody) { f.Cosigner = cosignedByRecovery() }, ErrGenesis},
		{"device with a key of the phrase", phrase, func(f *EntryBody) { f.Devices[0].SigPK = phrase.sigPK }, ErrKnownDevice},
		{"unusable recovery sealing key", phrase, func(f *EntryBody) {
			f.RecoveryKEMPK = append(slices.Clone(f.RecoveryKEMPK[:mlkemKeyBytes]), make([]byte, 32)...)
		}, ErrUnusableKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, err := Restore(nil)
			if err != nil {
				t.Fatalf("empty chain: %v", err)
			}
			first := genesisOf(phrase, a)
			tc.edit(&first)
			_, err = chain.Append(signEntry(t, first, tc.signer, nil))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if _, ok := chain.Newest(); ok != (tc.want == nil) {
				t.Fatalf("chain has an entry = %v after %v", ok, err)
			}
		})
	}
}

// Under a small-order key one signature fits every message, so the first entry
// must not be able to name its own weak recovery key.
func TestGenesisRefusesARecoveryKeyOfSmallOrder(t *testing.T) {
	phrase, a := newKeyPair(t), newKeyPair(t)
	first := genesisOf(phrase, a)
	first.RecoverySigPK = "01" + strings.Repeat("0", 62)
	body := encode(t, first)
	// R is the base point and S is 1: valid for every message under crypto/ed25519.
	forged := "58" + strings.Repeat("66", 31) + "01" + strings.Repeat("0", 62)
	hash := entryHash(body)
	weak, err := hex.DecodeString(first.RecoverySigPK)
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	sig, err := hex.DecodeString(forged)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	if !ed25519.Verify(weak, append([]byte("ovumcy/v2/registry-sig"), hash[:]...), sig) {
		t.Fatal("the forged signature no longer passes crypto/ed25519; the case proves nothing")
	}
	chain, err := Restore(nil)
	if err != nil {
		t.Fatalf("empty chain: %v", err)
	}
	if _, err := chain.Append(Signed{Body: body, Sig: forged}); !errors.Is(err, ErrSignature) {
		t.Fatalf("got %v, want %v", err, ErrSignature)
	}
}

func TestEntryPastTheSizeLimitIsRefused(t *testing.T) {
	h := newHousehold(t)
	next := successor(t, h.chain, h.a.id)
	next.Devices[1].LabelCT = make([]byte, MaxEntryBytes)
	if _, err := h.chain.Append(signEntry(t, next, h.a, nil)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want %v", err, ErrTooLarge)
	}

	// The size comes before the format: a later one gets no larger entries.
	later := slices.Concat([]byte(`{"format":2,`), make([]byte, MaxEntryBytes))
	if _, err := h.chain.Append(Signed{Body: later}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a later format: got %v, want %v", err, ErrTooLarge)
	}

	listed := next.Devices[0]
	next.Devices = slices.Repeat([]Device{listed}, 32)
	if size := len(encode(t, next)); size > MaxEntryBytes {
		t.Fatalf("32 devices take %d bytes", size)
	}
	next.Devices = append(next.Devices, listed)
	if size := len(encode(t, next)); size <= MaxEntryBytes {
		t.Fatalf("33 devices take %d bytes; the comment on MaxEntryBytes is wrong", size)
	}
}

// This body encodes back to itself, so only the field check refuses it.
func TestParseEntryRefusesAListNoWriterEmits(t *testing.T) {
	h := newHousehold(t)
	next := successor(t, h.chain, h.a.id)
	next.Devices = nil
	if _, err := ParseEntry(encode(t, next)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v, want %v", err, ErrMalformed)
	}
}

func TestSignatureTextIsStrict(t *testing.T) {
	h := newHousehold(t)
	next := successor(t, h.chain, h.a.id)
	startEpoch(&next)
	valid := signEntry(t, next, h.a, nil)
	for name, sig := range map[string]string{
		"empty":      "",
		"upper case": strings.ToUpper(valid.Sig),
		"cut":        valid.Sig[:126],
		"longer":     valid.Sig + "00",
		"not hex":    strings.Repeat("zz", 64),
	} {
		if _, err := h.chain.Append(Signed{Body: valid.Body, Sig: sig}); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: got %v, want %v", name, err, ErrMalformed)
		}
		if sig == "" {
			continue // an entry without a co-signature
		}
		if _, err := h.chain.Append(Signed{Body: valid.Body, Sig: valid.Sig, Cosig: sig}); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s as a co-signature: got %v, want %v", name, err, ErrMalformed)
		}
	}
	mustAppend(t, h.chain, valid)
}

// The steps of reading an entry, each broken together with a later one.
func TestReadingAnEntryTakesItsStepsInOrder(t *testing.T) {
	h := newHousehold(t)
	next := successor(t, h.chain, h.a.id)
	startEpoch(&next)
	valid := signEntry(t, next, h.a, nil)
	next.MinProtocol = 3
	laterProtocol := signEntry(t, next, h.a, nil)
	laterFormat := bytes.Replace(valid.Body, []byte(`"format":1`), []byte(`"format":2`), 1)
	object := func(members map[string]any) []byte { return encode(t, members) }

	for _, tc := range []struct {
		name   string
		object []byte
		want   error
	}{
		{"as written", object(map[string]any{"body": valid.Body, "sig": valid.Sig}), nil},
		{"a member the app passes over", object(map[string]any{"body": valid.Body, "sig": valid.Sig, "Body": 1}), nil},
		{"later format, no signature", object(map[string]any{"body": laterFormat}), ErrUnsupported},
		{"later format, signatures of another kind", object(map[string]any{
			"body": laterFormat, "sig": map[string]any{"alg": 2}, "cosig": []int{1}, "proof": true,
		}), ErrUnsupported},
		{"later protocol, no signature", object(map[string]any{"body": laterProtocol.Body}), ErrMalformed},
		{"later protocol, signature of another key", object(map[string]any{"body": laterProtocol.Body, "sig": valid.Sig}), ErrUnsupported},
		{"signature as a number", object(map[string]any{"body": valid.Body, "sig": 1}), ErrMalformed},
		{"co-signature null", object(map[string]any{"body": valid.Body, "sig": valid.Sig, "cosig": nil}), ErrMalformed},
		{"co-signature empty", object(map[string]any{"body": valid.Body, "sig": valid.Sig, "cosig": ""}), ErrMalformed},
		{"body as a list of bytes", object(map[string]any{"body": []int{123}, "sig": valid.Sig}), ErrMalformed},
		{"body with a line end", object(map[string]any{"body": base64.StdEncoding.EncodeToString(valid.Body) + "\n", "sig": valid.Sig}), ErrMalformed},
		{"body too long to decode", object(map[string]any{"body": strings.Repeat("*", 2*MaxEntryBytes), "sig": valid.Sig}), ErrTooLarge},
		{"null", []byte("null"), ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, err := Restore(h.stored)
			if err != nil {
				t.Fatalf("restore: %v", err)
			}
			var signed Signed
			if err := json.Unmarshal(tc.object, &signed); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if _, err := chain.Append(signed); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	for _, broken := range []string{``, `"text"`, `[]`, `{1:2}`, `{"body"`, `{"other":`} {
		if new(Signed).UnmarshalJSON([]byte(broken)) == nil {
			t.Errorf("%q is taken for a signed object", broken)
		}
	}
}

// Members that are passed over leave nothing behind, so a small request cannot
// take many times its size in memory. Whoever keeps them pays for each name of
// its own and only once for a repeated one; a build with the race detector
// takes more for both, so the two are compared and not measured against a number.
func TestUnknownMembersAreNotKept(t *testing.T) {
	const members = 100_000
	perMember := func(name func(i int) int) uint64 {
		var object bytes.Buffer
		object.WriteString(`{"sig":"00"`)
		for i := range members {
			fmt.Fprintf(&object, `,"%05x":1`, name(i))
		}
		object.WriteString(`}`)

		var signed Signed
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if err := signed.UnmarshalJSON(object.Bytes()); err != nil {
			t.Fatalf("decode: %v", err)
		}
		runtime.ReadMemStats(&after)
		if signed.Sig != "00" {
			t.Fatalf("got signature %q", signed.Sig)
		}
		return (after.TotalAlloc - before.TotalAlloc) / members
	}
	repeated := perMember(func(int) int { return 0 })
	distinct := perMember(func(i int) int { return i })
	t.Logf("bytes for a member: %d under one name, %d under names of their own", repeated, distinct)
	if distinct > repeated+repeated/2 {
		t.Fatalf("members that are passed over are kept: %d bytes each, %d under one name", distinct, repeated)
	}
}

func TestRestoreRemembersWhatOlderEntriesListed(t *testing.T) {
	h := newHousehold(t)
	restored, err := Restore(h.stored)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	want, _ := h.chain.Newest()
	if got, ok := restored.Newest(); !ok || got.Hash != want.Hash {
		t.Fatal("restored chain has another newest entry")
	}
	next := successor(t, restored, h.a.id)
	next.Devices = append(next.Devices, h.c.device("back"))
	if _, err := restored.Append(signEntry(t, next, h.a, nil)); !errors.Is(err, ErrKnownDevice) {
		t.Fatalf("revoked device after a restore: got %v, want %v", err, ErrKnownDevice)
	}

	phraseChange := func(phrase keyPair) error {
		next := successor(t, restored, h.a.id)
		next.RecoverySigPK, next.RecoveryKEMPK, next.Cosigner = phrase.sigPK, phrase.kemPK, cosignedByRecovery()
		startEpoch(&next)
		_, err := restored.Append(signEntry(t, next, h.a, &phrase))
		return err
	}
	if err := phraseChange(newKeyPair(t)); err != nil {
		t.Fatalf("phrase change: %v", err)
	}
	if err := phraseChange(h.phrase); !errors.Is(err, ErrKnownRecovery) {
		t.Fatalf("replaced phrase after a restore: got %v, want %v", err, ErrKnownRecovery)
	}
	if err := phraseChange(h.c); !errors.Is(err, ErrKnownRecovery) {
		t.Fatalf("keys of a revoked device as a phrase: got %v, want %v", err, ErrKnownRecovery)
	}
}

func TestRestoreRefusesADamagedChain(t *testing.T) {
	h := newHousehold(t)
	broken := slices.Clone(h.stored)
	broken[1] = bytes.Replace(broken[1], []byte(`"epoch":1`), []byte(`"epoch":2`), 1)
	for name, bodies := range map[string][][]byte{
		"first entry missing":  h.stored[1:],
		"middle entry missing": {h.stored[0], h.stored[2]},
		"entry changed":        broken,
		"not an entry":         {[]byte("{}")},
	} {
		if _, err := Restore(bodies); !errors.Is(err, ErrStoredChain) {
			t.Fatalf("%s: got %v, want %v", name, err, ErrStoredChain)
		}
	}
}

func TestVerifyDelivery(t *testing.T) {
	h := newHousehold(t)
	newest, _ := h.chain.Newest()
	valid := DeliveryBody{
		Format: 1, ScopeID: newest.ScopeID, Epoch: newest.Epoch, RecipientID: h.b.id, RegistryHash: newest.HashHex(),
		KEMSuite: 1, Enc: make([]byte, encapsulatedSize), CT: make([]byte, sealedKeyBytes), SenderID: h.a.id,
	}
	for _, tc := range []struct {
		name   string
		signer keyPair
		cosig  string
		edit   func(d *DeliveryBody)
		want   error
	}{
		{"to a device", h.a, "", func(*DeliveryBody) {}, nil},
		{"to the recovery key", h.a, "", func(d *DeliveryBody) { d.RecipientID = Recovery }, nil},
		{"another scope", h.a, "", func(d *DeliveryBody) { d.ScopeID = strings.Repeat("ab", idBytes) }, ErrDelivery},
		{"another epoch", h.a, "", func(d *DeliveryBody) { d.Epoch-- }, ErrDelivery},
		{"another entry", h.a, "", func(d *DeliveryBody) { d.RegistryHash = newest.Prev }, ErrDelivery},
		{"to a revoked device", h.a, "", func(d *DeliveryBody) { d.RecipientID = h.c.id }, ErrDelivery},
		{"from a revoked device", h.c, "", func(d *DeliveryBody) { d.SenderID = h.c.id }, ErrSigner},
		{"signed by another device", h.b, "", func(*DeliveryBody) {}, ErrSignature},
		{"with a co-signature", h.a, strings.Repeat("ab", 64), func(*DeliveryBody) {}, ErrCosignature},
		{"cut", h.a, "", func(d *DeliveryBody) { d.CT = d.CT[:47] }, ErrMalformed},
		{"too large", h.a, "", func(d *DeliveryBody) { d.Enc = make([]byte, MaxDeliveryBytes) }, ErrTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			delivery := valid
			tc.edit(&delivery)
			body := encode(t, delivery)
			digest := sha256.Sum256(body)
			sig := ed25519.Sign(tc.signer.sign, append([]byte("ovumcy/v2/epoch-delivery-sig"), digest[:]...))
			_, err := VerifyDelivery(newest, Signed{Body: body, Sig: hex.EncodeToString(sig), Cosig: tc.cosig})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestUsableSigningKey(t *testing.T) {
	usable := newKeyPair(t).sigPK
	if !usableSigningKey(usable) {
		t.Fatal("a generated key is refused")
	}
	for name, key := range map[string]string{
		"identity":                       "01" + strings.Repeat("0", 62),
		"identity with a sign bit":       "01" + strings.Repeat("0", 60) + "80",
		"identity, y not reduced":        "ee" + strings.Repeat("ff", 30) + "7f",
		"order 2":                        "ec" + strings.Repeat("ff", 30) + "7f",
		"order 4":                        strings.Repeat("0", 64),
		"order 4, y not reduced":         "ed" + strings.Repeat("ff", 30) + "7f",
		"order 8":                        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"order 8, the other y":           "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"not a point":                    "02" + strings.Repeat("0", 62),
		"not hex":                        strings.Repeat("zz", 32),
		"a valid key with one byte less": usable[:62],
	} {
		if usableSigningKey(key) {
			t.Errorf("%s is accepted", name)
		}
	}
}

func TestUsableSealingKey(t *testing.T) {
	usable := newKeyPair(t).kemPK
	for range 25 {
		if !usableSealingKey(newKeyPair(t).kemPK) {
			t.Fatal("a generated key is refused")
		}
	}
	withCurvePart := func(point []byte) []byte { return append(slices.Clone(usable[:mlkemKeyBytes]), point...) }
	one := make([]byte, 32)
	one[0] = 1
	// The base point u = 9 and its other spellings: 9 + 2^255 and p + 9.
	nine := make([]byte, 32)
	nine[0] = 9
	if !usableSealingKey(withCurvePart(nine)) {
		t.Fatal("the base point is refused")
	}
	nineTopBit := slices.Clone(nine)
	nineTopBit[31] = 0x80
	nineOverPrime := bytes.Repeat([]byte{0xff}, 32)
	nineOverPrime[0], nineOverPrime[31] = 0xf6, 0x7f
	outsideModulus := slices.Clone(usable)
	outsideModulus[0], outsideModulus[1] = 0xff, outsideModulus[1]|0x0f
	for name, key := range map[string][]byte{
		"x25519 zero":                    withCurvePart(make([]byte, 32)),
		"x25519 order 1":                 withCurvePart(one),
		"x25519 top bit set":             withCurvePart(nineTopBit),
		"x25519 not below the prime":     withCurvePart(nineOverPrime),
		"ml-kem coefficient over q":      outsideModulus,
		"a valid key with one byte less": usable[:len(usable)-1],
	} {
		if usableSealingKey(key) {
			t.Errorf("%s is accepted", name)
		}
	}
}
