package registry_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry/registrytest"
)

func TestVerifyEnvelopeHoldsABlobToTheNewestEntry(t *testing.T) {
	const generation = 7
	device, removed := registrytest.NewDevice(), registrytest.NewDevice()
	ledger := registrytest.NewLedger(registrytest.NewPhrase(), device)
	ledger.AddDevice(device, removed)
	earlierEpoch := ledger.Envelope(device, generation)
	ledger.Revoke(device, removed)
	good := ledger.Envelope(device, generation)
	lowered := slices.Clone(good)
	lowered[37] = 1
	ahead := &registrytest.Ledger{Phrase: ledger.Phrase, Entries: slices.Clone(ledger.Entries)}
	ahead.AddDevice(device, registrytest.NewDevice())
	if _, err := registry.VerifyEnvelope(ahead.Newest(), good, generation); err != nil {
		t.Fatalf("registry_seq below the newest entry: %v", err)
	}

	flipped := func(at int) []byte {
		envelope := slices.Clone(good)
		envelope[(at+len(envelope))%len(envelope)] ^= 1
		return envelope
	}
	for _, tc := range []struct {
		name       string
		envelope   []byte
		generation int64
		want       error
	}{
		{"a listed device's blob", good, generation, nil},
		{"counter below the generation", good, generation + 1, registry.ErrEnvelope},
		{"generation zero", ledger.Envelope(device, 0), 0, registry.ErrEnvelope},
		{"empty", nil, generation, registry.ErrEnvelope},
		{"one byte short of the smallest envelope", good[:86+24+4+16+64-1], generation, registry.ErrEnvelope},
		{"another format", flipped(0), generation, registry.ErrEnvelope},
		{"another suite", flipped(1), generation, registry.ErrEnvelope},
		{"another scope", flipped(2), generation, registry.ErrEnvelopeState},
		{"an earlier epoch", earlierEpoch, generation, registry.ErrEnvelopeState},
		{"a removed author", ledger.Envelope(removed, generation), generation, registry.ErrEnvelopeState},
		{"registry_seq above the newest entry", ahead.Envelope(device, generation), generation, registry.ErrEnvelopeState},
		{"registry_seq past every chain", flipped(30), generation, registry.ErrEnvelopeState},
		{"registry_seq lowered after signing", lowered, generation, registry.ErrEnvelope},
		{"changed nonce", flipped(86), generation, registry.ErrEnvelope},
		{"changed ciphertext", flipped(86 + 24), generation, registry.ErrEnvelope},
		{"changed signature", flipped(-1), generation, registry.ErrEnvelope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record, err := registry.VerifyEnvelope(ledger.Newest(), tc.envelope, tc.generation)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if (len(record) == registry.HeaderRecordBytes) != (tc.want == nil) {
				t.Fatalf("a record of %d bytes with %v", len(record), err)
			}
		})
	}
}

// A device that holds the record alone reaches the same head and signature
// check as one that holds the whole blob.
func TestAHeaderRecordCarriesWhatTheAuthorSigned(t *testing.T) {
	device := registrytest.NewDevice()
	ledger := registrytest.NewLedger(registrytest.NewPhrase(), device)
	envelope := ledger.Envelope(device, 7)
	record, err := registry.VerifyEnvelope(ledger.Newest(), envelope, 7)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	ciphertext := sha256.Sum256(envelope[110 : len(envelope)-64])
	if want := slices.Concat(envelope[:110], ciphertext[:], envelope[len(envelope)-64:]); len(record) != 206 || !slices.Equal(record, want) {
		t.Fatalf("record %x, want %x", record, want)
	}
	key, err := hex.DecodeString(ledger.Newest().Devices[0].SigPK)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	head := sha256.Sum256(slices.Concat([]byte("ovumcy/v2/head"), record[:142]))
	if !ed25519.Verify(key, slices.Concat([]byte("ovumcy/v2/blob-sig"), head[:]), record[142:]) {
		t.Fatal("the signature does not cover the record")
	}
}

// The helper other packages build their requests with follows the same rules.
func TestLedgerMakesAChainTheRulesAccept(t *testing.T) {
	a, b := registrytest.NewDevice(), registrytest.NewDevice()
	ledger := registrytest.NewLedger(registrytest.NewPhrase(), a)
	ledger.AddDevice(a, b)
	ledger.Revoke(a, b)
	ledger.ChangePhrase(a, registrytest.NewPhrase())
	chain, err := registry.Restore(nil)
	if err != nil {
		t.Fatalf("empty chain: %v", err)
	}
	for seq, signed := range ledger.Entries {
		if _, err := chain.Append(signed); err != nil {
			t.Fatalf("entry %d: %v", seq, err)
		}
	}
	for _, signed := range append(ledger.DeliverAll(a), ledger.Deliver(a, registry.Recovery)) {
		if _, err := registry.VerifyDelivery(ledger.Newest(), signed); err != nil {
			t.Fatalf("delivery: %v", err)
		}
	}
}
