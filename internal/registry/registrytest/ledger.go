// Package registrytest plays the client of protocol 2 in tests: it makes keys,
// signs registry entries and deliveries and seals blob envelopes the way a
// device does. The sealed parts are random bytes, which is all a server sees.
// Only tests import it.
package registrytest

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
)

// Party holds the keys of one device or of one recovery phrase.
type Party struct {
	ID    string
	SigPK string
	KEMPK []byte
	sign  ed25519.PrivateKey
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err) // codecov:ignore -- key generation and encoding of these fixed shapes do not fail; reached only from tests.
	}
	return value
}

func random(size int) []byte {
	raw := make([]byte, size)
	must(rand.Read(raw))
	return raw
}

// NewDevice makes a device with keys of its own.
func NewDevice() Party {
	private := ed25519.NewKeyFromSeed(random(ed25519.SeedSize))
	lattice := must(mlkem.GenerateKey768())
	curve := must(ecdh.X25519().GenerateKey(rand.Reader))
	return Party{
		ID:    hex.EncodeToString(random(16)),
		SigPK: hex.EncodeToString(private[ed25519.SeedSize:]),
		KEMPK: append(lattice.EncapsulationKey().Bytes(), curve.PublicKey().Bytes()...),
		sign:  private,
	}
}

// NewPhrase makes the keys of a recovery phrase.
func NewPhrase() Party {
	phrase := NewDevice()
	phrase.ID = registry.Recovery
	return phrase
}

// Listed is the party as an entry lists it, under a new sealed name each time.
func (p Party) Listed() registry.Device {
	return registry.Device{DeviceID: p.ID, SigPK: p.SigPK, KEMSuite: 1, KEMPK: p.KEMPK, LabelCT: random(104)}
}

func (p Party) signature(label string, digest [sha256.Size]byte) string {
	return hex.EncodeToString(ed25519.Sign(p.sign, append([]byte(label), digest[:]...)))
}

// Ledger is an account's registry as its devices know it.
type Ledger struct {
	Phrase  Party
	Entries []registry.Signed
}

// NewLedger starts a registry under a new scope with one device.
func NewLedger(phrase, device Party) *Ledger {
	ledger := &Ledger{Phrase: phrase}
	ledger.sign(registry.EntryBody{
		Format: 1, ScopeID: hex.EncodeToString(random(16)), Prev: strings.Repeat("0", 64), Epoch: 1,
		EpochKeyCommit: hex.EncodeToString(random(32)), MinProtocol: 2,
		RecoverySigPK: phrase.SigPK, RecoveryKEMSuite: 1, RecoveryKEMPK: phrase.KEMPK,
		Devices: []registry.Device{device.Listed()}, Signer: registry.Recovery,
	}, phrase, nil)
	return ledger
}

// Newest returns the newest entry.
func (l *Ledger) Newest() registry.Entry {
	return must(registry.ParseEntry(l.Entries[len(l.Entries)-1].Body))
}

// Append adds the entry that edit makes of an unchanged successor, signed by
// signer, and returns it. An entry that edit moves to another epoch commits to
// a key of its own. No rule is checked.
func (l *Ledger) Append(signer Party, edit func(next *registry.EntryBody)) registry.Signed {
	next := l.successor(signer)
	epoch := next.Epoch
	edit(&next)
	if next.Epoch != epoch {
		next.EpochKeyCommit = hex.EncodeToString(random(32))
	}
	return l.sign(next, signer, nil)
}

// AddDevice appends the entry with which signer lists device.
func (l *Ledger) AddDevice(signer, device Party) registry.Signed {
	return l.Append(signer, func(next *registry.EntryBody) {
		next.Devices = append(next.Devices, device.Listed())
	})
}

// Revoke appends the entry with which signer removes device.
func (l *Ledger) Revoke(signer, device Party) registry.Signed {
	return l.Append(signer, func(next *registry.EntryBody) {
		next.Devices = slices.DeleteFunc(next.Devices, func(listed registry.Device) bool { return listed.DeviceID == device.ID })
		next.Epoch++
	})
}

// ChangePhrase appends the entry with which signer replaces the phrase.
func (l *Ledger) ChangePhrase(signer, phrase Party) registry.Signed {
	next := l.successor(signer)
	cosigner := registry.Recovery
	next.RecoverySigPK, next.RecoveryKEMPK, next.Cosigner = phrase.SigPK, phrase.KEMPK, &cosigner
	next.Epoch++
	next.EpochKeyCommit = hex.EncodeToString(random(32))
	l.Phrase = phrase
	return l.sign(next, signer, &phrase)
}

func (l *Ledger) successor(signer Party) registry.EntryBody {
	newest := l.Newest()
	next := newest.EntryBody
	next.Seq++
	next.Prev = newest.HashHex()
	next.Signer, next.Cosigner = signer.ID, nil
	return next
}

func (l *Ledger) sign(body registry.EntryBody, signer Party, cosigner *Party) registry.Signed {
	encoded := must(json.Marshal(body))
	preimage := binary.BigEndian.AppendUint32([]byte("ovumcy/v2/registry-hash"), uint32(len(encoded))) // #nosec G115 -- a test entry is a few KB
	hash := sha256.Sum256(append(preimage, encoded...))
	signed := registry.Signed{Body: encoded, Sig: signer.signature("ovumcy/v2/registry-sig", hash)}
	if cosigner != nil {
		signed.Cosig = cosigner.signature("ovumcy/v2/registry-sig", hash)
	}
	l.Entries = append(l.Entries, signed)
	return signed
}

// Deliver seals the epoch key of the newest entry to recipientID, a device id
// or registry.Recovery.
func (l *Ledger) Deliver(sender Party, recipientID string) registry.Signed {
	newest := l.Newest()
	body := must(json.Marshal(registry.DeliveryBody{
		Format: 1, ScopeID: newest.ScopeID, Epoch: newest.Epoch, RecipientID: recipientID,
		RegistryHash: newest.HashHex(), KEMSuite: 1, Enc: random(1120), CT: random(48), SenderID: sender.ID,
	}))
	return registry.Signed{Body: body, Sig: sender.signature("ovumcy/v2/epoch-delivery-sig", sha256.Sum256(body))}
}

// Replacement is sender's signature for next, a recovery package of the newest
// entry, to replace stored without a new entry.
func (l *Ledger) Replacement(sender Party, stored, next []byte) string {
	newest := l.Newest()
	storedHash, nextHash := sha256.Sum256(stored), sha256.Sum256(next)
	return hex.EncodeToString(ed25519.Sign(sender.sign, slices.Concat([]byte("ovumcy/v2/package-replace-sig"),
		must(hex.DecodeString(newest.ScopeID)), newest.Hash[:], storedHash[:], nextHash[:])))
}

// DeliverAll seals the epoch key to every listed device.
func (l *Ledger) DeliverAll(sender Party) []registry.Signed {
	var deliveries []registry.Signed
	for _, device := range l.Newest().Devices {
		deliveries = append(deliveries, l.Deliver(sender, device.DeviceID))
	}
	return deliveries
}

// Envelope seals a v5 blob for the newest entry with the given counter.
func (l *Ledger) Envelope(author Party, counter int64) []byte {
	newest := l.Newest()
	envelope := []byte{5, 1}
	envelope = append(envelope, must(hex.DecodeString(newest.ScopeID))...)
	envelope = binary.BigEndian.AppendUint32(envelope, newest.Epoch)
	envelope = binary.BigEndian.AppendUint64(envelope, uint64(counter))    // #nosec G115 -- a test's own positive counter
	envelope = binary.BigEndian.AppendUint64(envelope, uint64(newest.Seq)) // #nosec G115 -- never negative
	envelope = append(envelope, make([]byte, 32)...)
	envelope = append(envelope, must(hex.DecodeString(author.ID))...)
	envelope = append(envelope, random(24)...)
	ciphertext := random(64)
	sum := sha256.Sum256(ciphertext)
	head := sha256.Sum256(slices.Concat([]byte("ovumcy/v2/head"), envelope, sum[:]))
	envelope = append(envelope, ciphertext...)
	return append(envelope, must(hex.DecodeString(author.signature("ovumcy/v2/blob-sig", head)))...)
}
