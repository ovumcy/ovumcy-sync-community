package opaquejudge

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	judge "github.com/bytemare/opaque"

	"github.com/ovumcy/ovumcy-sync-community/internal/opaque"
)

const rounds = 40

func random(size int) []byte {
	out := make([]byte, size)
	_, _ = rand.Read(out)
	return out
}

// unused marks a ticket that nobody has used.
func unused([]byte, time.Time) error { return nil }

func b64(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }

func unb64(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// newKeySet makes the record for unknown names the way a client makes a record,
// with a key that nobody keeps.
func newKeySet(t *testing.T, id string) opaque.KeySet {
	t.Helper()
	conf := configuration("")
	private, _ := conf.KeyGen()
	_, nobody := conf.KeyGen()
	record := append(nobody.Encode(), random(32)...)
	return opaque.KeySet{
		ID: id, OPRFSeed: random(32), PrivateKey: private.Encode(),
		UnknownNameRecord: append(record, make([]byte, 64)...),
	}
}

// configuration leaves the key stretching out: the server has no part in it.
func configuration(context string) *judge.Configuration {
	return &judge.Configuration{
		Context: []byte(context), KDF: crypto.SHA256, MAC: crypto.SHA256, Hash: crypto.SHA256,
		OPRF: judge.P256Sha256, AKE: judge.P256Sha256,
	}
}

func newClient(t *testing.T, context string) *judge.Client {
	t.Helper()
	client, err := configuration(context).Client()
	must(t, err)
	return client
}

// newRecord finishes a registration the server answered.
func newRecord(t *testing.T, client *judge.Client, response string) string {
	t.Helper()
	message, err := client.Deserialize.RegistrationResponse(unb64(t, response))
	must(t, err)
	record, _, err := client.RegistrationFinalize(message, nil, nil)
	must(t, err)
	return b64(record.Serialize())
}

func confirmation(sessionKey []byte, purpose, target string, body []byte) string {
	m := hmac.New(sha256.New, sessionKey)
	m.Write([]byte("ovumcy/v2/opaque-confirm"))
	for _, value := range []string{purpose, target} {
		m.Write(binary.BigEndian.AppendUint32(nil, uint32(len(value))))
		m.Write([]byte(value))
	}
	hash := sha256.Sum256(body)
	m.Write(hash[:])
	return b64(m.Sum(nil))
}

func TestAnotherClientSignsInHere(t *testing.T) {
	older, newer := newKeySet(t, "older"), newKeySet(t, "newer")
	before, err := opaque.NewServer(opaque.KindSync, []opaque.KeySet{older})
	must(t, err)
	server, err := opaque.NewServer(opaque.KindSync, []opaque.KeySet{older, newer})
	must(t, err)

	for round := range rounds {
		name, password := hex.EncodeToString(random(1+round)), random(1+7*round)
		target, body := "", random(100*round)

		// The record is made under the older key set, as before a change of keys.
		client := newClient(t, "")
		request, err := client.RegistrationInit(password)
		must(t, err)
		answer, err := before.StartRecord(opaque.Register, name, "", b64(request.Serialize()))
		must(t, err)
		stored, err := before.FinishRecord(opaque.Register, name, "", answer.Ticket, newRecord(t, client, answer.RegistrationResponse))
		must(t, err)
		account := opaque.Account{ID: "account-" + name, Name: name, Stored: stored}

		// signIn returns the other client's verdict on KE2 and, if good, the proof.
		signIn := func(purpose opaque.Purpose, account opaque.Account, password []byte, registration string) (opaque.ProofStart, string, []byte, error) {
			client := newClient(t, "ovumcy/v2/opaque-context/sync/1/"+string(purpose)+"/sync.example.org")
			ke1, err := client.GenerateKE1(password)
			must(t, err)
			start, err := server.StartProof(purpose, "sync.example.org", name, account, b64(ke1.Serialize()), registration)
			must(t, err)
			ke2, err := client.Deserialize.KE2(unb64(t, start.KE2))
			must(t, err)
			ke3, sessionKey, _, err := client.GenerateKE3(ke2, nil, nil)
			if err != nil {
				return start, "", nil, err
			}
			return start, start.Ticket + "." + b64(ke3.Serialize()) + "." + confirmation(sessionKey, string(purpose), target, body), sessionKey, nil
		}
		prove := func(purpose opaque.Purpose, proof string) *opaque.Proof {
			opened, err := server.OpenProof(purpose, proof, unused)
			must(t, err)
			confirmed, err := opened.Confirm(target, body)
			must(t, err)
			proven, err := confirmed.For(account)
			must(t, err)
			return proven
		}

		_, proof, _, err := signIn(opaque.SignIn, account, password, "")
		must(t, err)
		prove(opaque.SignIn, proof)

		if _, _, _, err := signIn(opaque.SignIn, account, append([]byte("x"), password...), ""); err == nil {
			t.Fatal("a wrong password signs in")
		}
		if _, _, _, err := signIn(opaque.SignIn, opaque.Account{}, password, ""); err == nil {
			t.Fatal("a name without an account signs in")
		}

		// A password change moves the account to the newest key set.
		changed := random(20)
		client = newClient(t, "")
		request, err = client.RegistrationInit(changed)
		must(t, err)
		start, proof, sessionKey, err := signIn(opaque.ChangePassword, account, password, b64(request.Serialize()))
		must(t, err)
		m := hmac.New(sha256.New, sessionKey)
		m.Write([]byte("ovumcy/v2/opaque-new-record\x01"))
		m.Write(request.Serialize())
		m.Write(unb64(t, start.RegistrationResponse))
		if !bytes.Equal(m.Sum(nil), unb64(t, start.RegistrationMAC)) {
			t.Fatal("registration_mac differs")
		}
		old := account
		stored, err = prove(opaque.ChangePassword, proof).NewStored(newRecord(t, client, start.RegistrationResponse))
		must(t, err)
		if id, _ := opaque.StoredKeyID(stored); id != "newer" {
			t.Fatalf("the new record is under key set %q", id)
		}

		// A proof begun before the change is worth nothing after it.
		_, late, _, err := signIn(opaque.SignIn, old, password, "")
		must(t, err)
		account.Stored = stored
		opened, err := server.OpenProof(opaque.SignIn, late, unused)
		must(t, err)
		confirmed, err := opened.Confirm(target, body)
		must(t, err)
		if _, err := confirmed.For(account); !errors.Is(err, opaque.ErrTicket) {
			t.Fatalf("a proof of the old password: %v", err)
		}

		_, proof, _, err = signIn(opaque.SignIn, account, changed, "")
		must(t, err)
		prove(opaque.SignIn, proof)
	}
}

func TestTheProductDoesNotContainTheOtherImplementation(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "github.com/ovumcy/ovumcy-sync-community/cmd/...").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "ovumcy-sync-community/internal/services") {
		t.Fatalf("not the packages of the product:\n%s", out)
	}
	for _, path := range strings.Fields(string(out)) {
		if strings.Contains(path, "bytemare") || strings.Contains(path, "gtank") || strings.HasSuffix(path, "/opaquejudge") {
			t.Errorf("the product contains %s", path)
		}
	}
}
