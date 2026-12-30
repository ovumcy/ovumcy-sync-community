package opaque

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// The three files in testdata are unchanged copies of
// docs/security/test-vectors/opaque-*.json in ovumcy/ovumcy-app, where the
// README beside them says how they were made.

func readVectors(t testing.TB, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

func unhex(t testing.TB, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func b64(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }

func wantBytes(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs\n got %x\nwant %x", what, got, want)
	}
}

func TestRFC9807Vectors(t *testing.T) {
	var file struct {
		RFC9807            []map[string]string `json:"rfc9807"`
		RFC9807UnknownName []map[string]string `json:"rfc9807UnknownName"`
	}
	readVectors(t, "opaque-published.json", &file)
	if len(file.RFC9807) != 2 || len(file.RFC9807UnknownName) != 1 {
		t.Fatalf("%d and %d vectors, want 2 and 1", len(file.RFC9807), len(file.RFC9807UnknownName))
	}
	for _, v := range slices.Concat(file.RFC9807, file.RFC9807UnknownName) {
		t.Run(v["id"], func(t *testing.T) {
			value := func(key string) []byte { return unhex(t, v[key]) }
			keys := serverKeys{oprfSeed: value("oprf_seed"), private: value("server_private_key"), public: value("server_public_key")}
			public, err := publicKey(keys.private)
			if err != nil {
				t.Fatal(err)
			}
			wantBytes(t, "server public key", public, keys.public)

			record := value("registration_upload")
			unknown := len(record) == 0
			if unknown {
				record = slices.Concat(value("client_public_key"), value("masking_key"), make([]byte, envelopeBytes))
			} else {
				response, err := keys.answerRegistration(value("credential_identifier"), value("registration_request"))
				if err != nil {
					t.Fatal(err)
				}
				wantBytes(t, "registration response", response, value("registration_response"))
			}
			ke2, state, err := keys.answerSignIn(
				transcriptNames{value("Context"), value("client_identity"), value("server_identity")},
				value("credential_identifier"), record, value("KE1"),
				signInRandom{value("masking_nonce"), value("server_nonce"), value("server_keyshare_seed")})
			if err != nil {
				t.Fatal(err)
			}
			wantBytes(t, "KE2", ke2, value("KE2"))
			if !unknown {
				wantBytes(t, "KE3", state.ke3, value("KE3"))
				wantBytes(t, "session key", state.sessionKey, value("session_key"))
			}
		})
	}
}

func TestAll300Cases(t *testing.T) {
	var file struct {
		Columns []string
		Cases   [][]string
	}
	readVectors(t, "opaque-cases.v1.json", &file)
	count := map[string]int{}
	for i, row := range file.Cases {
		value := func(column string) []byte { return unhex(t, row[slices.Index(file.Columns, column)]) }
		keys := serverKeys{oprfSeed: value("oprfSeed"), private: value("serverPrivate"), public: value("serverPublic")}
		response, err := keys.answerRegistration(value("credentialIdentifier"), value("request"))
		if err != nil || !bytes.Equal(response, value("response")) {
			t.Errorf("case %d: registration response differs: %v", i, err)
		}
		if err := checkRecord(value("upload")); err != nil {
			t.Errorf("case %d: record refused: %v", i, err)
		}
		ke2, state, err := keys.answerSignIn(
			transcriptNames{value("context"), value("clientIdentity"), value("serverIdentity")},
			value("credentialIdentifier"), value("record"), value("ke1"),
			signInRandom{value("maskingNonce"), value("serverNonce"), value("serverSeed")})
		if err != nil || !bytes.Equal(ke2, value("ke2")) {
			t.Errorf("case %d: KE2 differs: %v", i, err)
		}
		if !bytes.Equal(state.ke3, value("expectedKe3")) || !bytes.Equal(state.sessionKey, value("session")) {
			t.Errorf("case %d: KE3 or session key differs", i)
		}
		count[row[slices.Index(file.Columns, "kind")]]++
	}
	if want := map[string]int{"signed_in": 205, "wrong_password": 45, "unknown_name": 50}; !maps.Equal(count, want) {
		t.Errorf("cases %v, want %v", count, want)
	}
}

// productVectors is opaque-vectors.v1.json, as far as a server needs it.
type productVectors struct {
	Servers map[Kind]struct {
		OPRFSeedHex, ServerPrivateHex, ServerPublicHex string
	}
	Registrations    []registrationVector
	SignIns          []signInVector
	NewRecordAnswers []struct {
		SignIn, Registration, RegistrationMacHex string
	}
	Contexts      []labelVector
	ServerNames   []struct{ URL, Name string }
	RecordTickets []labelVector
	Points        struct {
		AcceptedHex string
		Refused     []struct{ ID, PointHex string }
	}
}

type registrationVector struct {
	ID                                                 string
	Server                                             Kind
	NormalizedName, RequestHex, ResponseHex, RecordHex string
	StoredValue                                        string
}

type signInVector struct {
	ID                                             string
	Server                                         Kind
	Purpose                                        Purpose
	ServerName                                     ServerName
	CredentialIdentifierUtf8, RecordHex            string
	MaskingNonceHex, ServerNonceHex, ServerSeedHex string
	Ke1Hex, Ke2Hex, ExpectedKe3Hex, SessionHex     string
	Target, BodyUtf8, ConfirmHex                   string
}

type labelVector struct {
	Server                     Kind
	Purpose                    Purpose
	ServerName                 ServerName
	ContextUtf8, TicketAadUtf8 string
}

func readProductVectors(t testing.TB) productVectors {
	t.Helper()
	var v productVectors
	readVectors(t, "opaque-vectors.v1.json", &v)
	return v
}

// madeUpRecord is a record of nobody, with a valid point.
func madeUpRecord(t testing.TB, fill byte) []byte {
	t.Helper()
	return append(unhex(t, readProductVectors(t).Points.AcceptedHex), bytes.Repeat([]byte{fill}, recordBytes-pointBytes)...)
}

// signInFixture is a server that answers as in one published sign-in, so that
// the KE3 and the confirmation of that vector are the right ones for it.
type signInFixture struct {
	server  *Server
	vector  signInVector
	name    string
	account Account
	request string // The registration request of a password change.
	clock   time.Time
}

func newSignInFixture(t testing.TB, id string) *signInFixture {
	t.Helper()
	vectors := readProductVectors(t)
	at := slices.IndexFunc(vectors.SignIns, func(v signInVector) bool { return v.ID == id })
	if at < 0 {
		t.Fatalf("no vector %q", id)
	}
	v := vectors.SignIns[at]
	f := &signInFixture{
		vector: v, name: strings.TrimPrefix(v.CredentialIdentifierUtf8, "ovumcy/v2/opaque-name/"),
		clock: time.Unix(1_800_000_000, 0),
	}
	unknown := madeUpRecord(t, 7)
	if id == "unknown-name" {
		unknown = unhex(t, v.RecordHex)
	} else {
		f.account = Account{ID: "account-1", Name: f.name, Stored: storedRecord{"1", unhex(t, v.RecordHex)}.String()}
	}
	keys := vectors.Servers[v.Server]
	server, err := NewServer(v.Server, []KeySet{{
		ID: "1", OPRFSeed: unhex(t, keys.OPRFSeedHex), PrivateKey: unhex(t, keys.ServerPrivateHex), UnknownNameRecord: unknown,
	}})
	if err != nil {
		t.Fatal(err)
	}
	server.random = func() signInRandom {
		return signInRandom{unhex(t, v.MaskingNonceHex), unhex(t, v.ServerNonceHex), unhex(t, v.ServerSeedHex)}
	}
	server.now = func() time.Time { return f.clock }
	if v.Purpose == ChangePassword {
		for _, r := range vectors.Registrations {
			if r.ID == "new-record" {
				f.request = b64(unhex(t, r.RequestHex))
			}
		}
	}
	f.server = server
	return f
}

func (f *signInFixture) start(t testing.TB) ProofStart {
	t.Helper()
	start, err := f.server.StartProof(f.vector.Purpose, f.vector.ServerName, f.name, f.account, b64(unhex(t, f.vector.Ke1Hex)), f.request)
	if err != nil {
		t.Fatal(err)
	}
	return start
}

// open opens a proof whose ticket nobody has used.
func (f *signInFixture) open(purpose Purpose, text string) (*OpenedProof, error) {
	return f.server.OpenProof(purpose, text, func([]byte, time.Time) error { return nil })
}

// proof is the header the app would send for the published action.
func (f *signInFixture) proof(t testing.TB, ticket string) string {
	t.Helper()
	return ticket + "." + b64(unhex(t, f.vector.ExpectedKe3Hex)) + "." + b64(unhex(t, f.vector.ConfirmHex))
}

func TestPublishedSignInsRunThroughTheServer(t *testing.T) {
	for _, id := range []string{"sign-in", "remove-device", "change-password"} {
		t.Run(id, func(t *testing.T) {
			f := newSignInFixture(t, id)
			start := f.start(t)
			if start.KE2 != b64(unhex(t, f.vector.Ke2Hex)) || start.Profile != 1 {
				t.Fatalf("KE2 or profile differs: %+v", start)
			}
			opened, err := f.open(f.vector.Purpose, f.proof(t, start.Ticket))
			if err != nil {
				t.Fatal(err)
			}
			wantBytes(t, "session key", opened.ticket.sessionKey, unhex(t, f.vector.SessionHex))
			confirmed, err := opened.Confirm(f.vector.Target, []byte(f.vector.BodyUtf8))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := confirmed.For(f.account); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, id := range []string{"wrong-password", "unknown-name"} {
		t.Run(id, func(t *testing.T) {
			f := newSignInFixture(t, id)
			if start := f.start(t); start.KE2 != b64(unhex(t, f.vector.Ke2Hex)) {
				t.Error("KE2 differs")
			}
		})
	}
}

func TestPublishedRegistrationsRunThroughTheServer(t *testing.T) {
	vectors := readProductVectors(t)
	if len(vectors.Registrations) != 3 {
		t.Fatalf("%d registrations, want 3", len(vectors.Registrations))
	}
	for _, v := range vectors.Registrations {
		t.Run(v.ID, func(t *testing.T) {
			keys := vectors.Servers[v.Server]
			server, err := NewServer(v.Server, []KeySet{{
				ID: "1", OPRFSeed: unhex(t, keys.OPRFSeedHex), PrivateKey: unhex(t, keys.ServerPrivateHex), UnknownNameRecord: madeUpRecord(t, 7),
			}})
			if err != nil {
				t.Fatal(err)
			}
			start, err := server.StartRecord(Register, v.NormalizedName, "", b64(unhex(t, v.RequestHex)))
			if err != nil {
				t.Fatal(err)
			}
			if start.RegistrationResponse != b64(unhex(t, v.ResponseHex)) || start.Profile != 1 {
				t.Errorf("response or profile differs: %+v", start)
			}
			stored, err := server.FinishRecord(Register, v.NormalizedName, "", start.Ticket, b64(unhex(t, v.RecordHex)))
			if err != nil || stored != v.StoredValue {
				t.Errorf("stored %q, %v, want %q", stored, err, v.StoredValue)
			}
			if id, ok := StoredKeyID(stored); id != "1" || !ok {
				t.Errorf("key id %q, %v", id, ok)
			}
		})
	}
}

func TestAPasswordChangeCarriesTheNewRecord(t *testing.T) {
	vectors := readProductVectors(t)
	f := newSignInFixture(t, "change-password")
	start := f.start(t)
	at := slices.IndexFunc(vectors.Registrations, func(r registrationVector) bool { return r.ID == "new-record" })
	registration := vectors.Registrations[at]
	if start.RegistrationResponse != b64(unhex(t, registration.ResponseHex)) {
		t.Error("registration response differs")
	}
	if start.RegistrationMAC != b64(unhex(t, vectors.NewRecordAnswers[0].RegistrationMacHex)) {
		t.Error("registration_mac differs")
	}
	stored, err := f.prove(t, start).NewStored(b64(unhex(t, registration.RecordHex)))
	if err != nil || stored != registration.StoredValue {
		t.Errorf("stored %q, %v, want %q", stored, err, registration.StoredValue)
	}
}

// prove runs the published action to the end.
func (f *signInFixture) prove(t testing.TB, start ProofStart) *Proof {
	t.Helper()
	opened, err := f.open(f.vector.Purpose, f.proof(t, start.Ticket))
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := opened.Confirm(f.vector.Target, []byte(f.vector.BodyUtf8))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := confirmed.For(f.account)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

// The names that the app sends are taken as they are.
func TestPublishedServerNamesAreTaken(t *testing.T) {
	names := readProductVectors(t).ServerNames
	if len(names) != 7 {
		t.Fatalf("%d names, want 7", len(names))
	}
	for _, v := range names {
		if got, err := ParseServerName(v.Name); err != nil || string(got) != v.Name {
			t.Errorf("%s of %s: %q, %v", v.Name, v.URL, got, err)
		}
	}
}

// The purposes and labels are a contract with the app: both lists are compared
// whole, in both directions.
func TestPurposesAndLabelsMatchTheVectors(t *testing.T) {
	vectors := readProductVectors(t)
	compare := func(what string, published []labelVector, ours map[Kind][]Purpose) {
		t.Helper()
		seen := map[Kind][]Purpose{}
		for _, v := range published {
			server := &Server{kind: v.Server}
			if got := server.ticketLabel(v.Purpose); got != v.TicketAadUtf8 {
				t.Errorf("%s: ticket label %q, want %q", what, got, v.TicketAadUtf8)
			}
			if got := server.contextLabel(v.Purpose, v.ServerName); v.ContextUtf8 != "" && got != v.ContextUtf8 {
				t.Errorf("%s: context %q, want %q", what, got, v.ContextUtf8)
			}
			seen[v.Server] = append(seen[v.Server], v.Purpose)
		}
		for _, kind := range []Kind{KindSync, KindAccount} {
			got, want := slices.Sorted(slices.Values(ours[kind])), slices.Sorted(slices.Values(seen[kind]))
			if !slices.Equal(got, want) {
				t.Errorf("%s of %s: %v, want %v", what, kind, got, want)
			}
		}
	}
	compare("proofs", vectors.Contexts, proofPurposes)
	compare("record tickets", vectors.RecordTickets, recordPurposes)
}
