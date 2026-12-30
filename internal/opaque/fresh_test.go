package opaque

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// The other tests take the random values of the published vectors, so here the
// server draws its own.
func TestEveryAnswerDrawsFreshValues(t *testing.T) {
	f := newSignInFixture(t, "unknown-name")
	f.server.random = newSignInRandom
	const maskedBytes = recordBytes - hashBytes
	parts := func() map[string][]byte {
		t.Helper()
		start := f.start(t)
		ke2, err := decodeText(start.KE2, ke2Bytes)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := f.server.tickets.open(start.Ticket, f.server.ticketLabel(f.vector.Purpose), proofTicketBytes)
		if err != nil {
			t.Fatal(err)
		}
		ticket, _ := decodeProofTicket(plain)
		credential := ke2[pointBytes:]
		signIn := credential[nonceBytes+maskedBytes:]
		return map[string][]byte{
			"masking nonce":                 credential[:nonceBytes],
			"server nonce":                  signIn[:nonceBytes],
			"server key share":              signIn[nonceBytes : nonceBytes+pointBytes],
			"ticket id":                     ticket.id,
			"account of an unknown name":    ticket.account,
			"credential of an unknown name": ticket.credential,
		}
	}
	first, second := parts(), parts()
	for name, value := range first {
		if bytes.Equal(value, second[name]) {
			t.Errorf("%s: the same in two answers", name)
		}
	}
}

// The table of used tickets stops a second use only when one ticket always
// opens with one id, and never with the id of another.
func TestATicketAlwaysOpensWithItsOwnID(t *testing.T) {
	f := newSignInFixture(t, "sign-in")
	open := func(proof string) []byte {
		t.Helper()
		var marked []byte
		_, err := f.server.OpenProof(SignIn, proof, func(id []byte, _ time.Time) error {
			marked = id
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return marked
	}
	first, second := f.proof(t, f.start(t).Ticket), f.proof(t, f.start(t).Ticket)
	id := open(first)
	wantBytes(t, "the id of a ticket opened again", open(first), id)
	if bytes.Equal(open(second), id) {
		t.Error("two tickets have one id")
	}
}

func TestNewRecordsBelongToTheNewestKeySet(t *testing.T) {
	f := newSignInFixture(t, "change-password")
	keys := readProductVectors(t).Servers[f.vector.Server]
	older := KeySet{
		ID: "1", OPRFSeed: unhex(t, keys.OPRFSeedHex), PrivateKey: unhex(t, keys.ServerPrivateHex), UnknownNameRecord: madeUpRecord(t, 7),
	}
	newer := KeySet{
		ID: "2", OPRFSeed: bytes.Repeat([]byte{2}, hashBytes), PrivateKey: bytes.Repeat([]byte{2}, scalarBytes), UnknownNameRecord: madeUpRecord(t, 8),
	}
	serverWith := func(sets ...KeySet) *Server {
		t.Helper()
		server, err := NewServer(f.vector.Server, sets)
		if err != nil {
			t.Fatal(err)
		}
		server.random, server.now = f.server.random, f.server.now
		return server
	}
	want, err := serverWith(newer).StartRecord(Register, f.name, "", f.request)
	if err != nil {
		t.Fatal(err)
	}
	record := b64(madeUpRecord(t, 9))

	f.server = serverWith(older, newer)
	registration, err := f.server.StartRecord(Register, f.name, "", f.request)
	if err != nil {
		t.Fatal(err)
	}
	if registration.RegistrationResponse != want.RegistrationResponse {
		t.Error("a registration is not answered from the newest key set")
	}
	stored, err := f.server.FinishRecord(Register, f.name, "", registration.Ticket, record)
	if id, _ := StoredKeyID(stored); err != nil || id != "2" {
		t.Errorf("a registration is stored under the key set %q, %v", id, err)
	}

	// The account still has its record under the older set.
	change := f.start(t)
	if change.RegistrationResponse != want.RegistrationResponse {
		t.Error("a password change is not answered from the newest key set")
	}
	stored, err = f.prove(t, change).NewStored(record)
	if id, _ := StoredKeyID(stored); err != nil || id != "2" {
		t.Errorf("a password change is stored under the key set %q, %v", id, err)
	}
}

func TestAStoredRecordHasOneForm(t *testing.T) {
	record := b64(madeUpRecord(t, 9))
	for name, prefix := range map[string]string{
		"another prefix":       "opaque2$k1$1$",
		"key id in upper case": "opaque1$K1$1$",
		"no key id":            "opaque1$$1$",
		"a profile not in use": "opaque1$k1$2$",
		"key id of 33 letters": "opaque1$" + strings.Repeat("k", maxKeyID+1) + "$1$",
	} {
		if id, ok := StoredKeyID(prefix + record); id != "" || ok {
			t.Errorf("%s: %q, %v", name, id, ok)
		}
	}
}
