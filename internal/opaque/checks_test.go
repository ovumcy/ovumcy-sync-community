package opaque

import (
	"bytes"
	"errors"
	"go/parser"
	"go/token"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// One test for each check of the server in the table "Checks on received
// values" of the specification. removed_test.go takes every check out alone and
// expects this package's tests to fail.

// orderHex is the order of P-256.
const orderHex = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"

func wantError(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: %v, want %v", what, err, want)
	}
}

type badPoint struct {
	name string
	raw  []byte
}

func badPoints(t *testing.T) []badPoint {
	t.Helper()
	refused := readProductVectors(t).Points.Refused
	if len(refused) != 9 {
		t.Fatalf("%d refused points, want 9", len(refused))
	}
	var out []badPoint
	for _, p := range refused {
		out = append(out, badPoint{p.ID, unhex(t, p.PointHex)})
	}
	return out
}

// coreFixture is a valid input of answerSignIn.
func coreFixture(t *testing.T) (keys serverKeys, record, ke1 []byte) {
	t.Helper()
	private, public, err := deriveKeyPair(bytes.Repeat([]byte{1}, scalarBytes), infoDHKey)
	if err != nil {
		t.Fatal(err)
	}
	keys = serverKeys{oprfSeed: bytes.Repeat([]byte{2}, hashBytes), private: private, public: public}
	ke1 = slices.Concat(public, make([]byte, nonceBytes), public)
	return keys, madeUpRecord(t, 3), ke1
}

func TestEveryReceivedPointIsChecked(t *testing.T) {
	keys, record, ke1 := coreFixture(t)
	for _, p := range badPoints(t) {
		_, err := keys.answerRegistration([]byte("a"), p.raw)
		wantError(t, "blinded element at registration, "+p.name, err, ErrMessage)
		wantError(t, "client key at registration, "+p.name, checkRecord(slices.Concat(p.raw, record[pointBytes:])), ErrMessage)
		for what, m := range map[string]struct{ record, ke1 []byte }{
			"blinded element at sign-in": {record, slices.Concat(p.raw, ke1[pointBytes:])},
			"client key share":           {record, slices.Concat(ke1[:pointBytes+nonceBytes], p.raw)},
			"client key at sign-in":      {slices.Concat(p.raw, record[pointBytes:]), ke1},
		} {
			ke2, state, err := keys.answerSignIn(transcriptNames{}, []byte("a"), m.record, m.ke1, newSignInRandom())
			wantError(t, what+", "+p.name, err, ErrMessage)
			if ke2 != nil || state.sessionKey != nil {
				t.Errorf("%s, %s: an answer came with the error", what, p.name)
			}
		}
	}
}

// nistec reads these too, so only the length of 33 bytes keeps them out.
func TestOnlyTheCompressedFormOfAPointIsRead(t *testing.T) {
	for _, p := range badPoints(t) {
		if _, err := decodePoint(p.raw); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: %v", p.name, err)
		}
	}
	if _, err := decodePoint(unhex(t, readProductVectors(t).Points.AcceptedHex)); err != nil {
		t.Errorf("the valid point: %v", err)
	}
}

func TestCoreMessagesHaveOneLength(t *testing.T) {
	keys, record, ke1 := coreFixture(t)
	for _, change := range []func([]byte) []byte{
		func(b []byte) []byte { return b[:len(b)-1] },
		func(b []byte) []byte { return slices.Concat(b, []byte{0}) },
		func([]byte) []byte { return nil },
	} {
		_, _, err := keys.answerSignIn(transcriptNames{}, []byte("a"), record, change(ke1), newSignInRandom())
		wantError(t, "KE1", err, ErrMessage)
		_, _, err = keys.answerSignIn(transcriptNames{}, []byte("a"), change(record), ke1, newSignInRandom())
		wantError(t, "record at sign-in", err, ErrMessage)
		wantError(t, "record at registration", checkRecord(change(record)), ErrMessage)
	}
}

func TestValuesFitTheirLengthFields(t *testing.T) {
	keys, record, ke1 := coreFixture(t)
	fits, long := make([]byte, 0xffff), make([]byte, 0x10000)
	for what, make := range map[string]func([]byte) (transcriptNames, []byte){
		"context":         func(v []byte) (transcriptNames, []byte) { return transcriptNames{context: v}, []byte("a") },
		"client identity": func(v []byte) (transcriptNames, []byte) { return transcriptNames{clientIdentity: v}, []byte("a") },
		"server identity": func(v []byte) (transcriptNames, []byte) { return transcriptNames{serverIdentity: v}, []byte("a") },
		"name":            func(v []byte) (transcriptNames, []byte) { return transcriptNames{}, v },
	} {
		names, id := make(fits)
		if _, _, err := keys.answerSignIn(names, id, record, ke1, newSignInRandom()); err != nil {
			t.Errorf("%s of 65535 bytes: %v", what, err)
		}
		names, id = make(long)
		_, _, err := keys.answerSignIn(names, id, record, ke1, newSignInRandom())
		wantError(t, what+" of 65536 bytes", err, ErrMessage)
	}
}

func TestSharedSecretIsNeverTheIdentity(t *testing.T) {
	point, err := decodePoint(unhex(t, readProductVectors(t).Points.AcceptedHex))
	if err != nil {
		t.Fatal(err)
	}
	for name, scalar := range map[string][]byte{"zero": make([]byte, scalarBytes), "the group order": unhex(t, orderHex)} {
		out, err := multiply(scalar, point)
		wantError(t, name, err, ErrMessage)
		if out != nil {
			t.Errorf("%s: %x", name, out)
		}
	}
}

func TestReductionMatchesMathBig(t *testing.T) {
	order := new(big.Int).SetBytes(unhex(t, orderHex))
	inputs := [][]byte{make([]byte, wideHashBytes), bytes.Repeat([]byte{0xff}, wideHashBytes)}
	for _, delta := range []int64{-1, 0, 1} {
		inputs = append(inputs, new(big.Int).Add(order, big.NewInt(delta)).FillBytes(make([]byte, wideHashBytes)))
	}
	for range 200 {
		inputs = append(inputs, randomBytes(wideHashBytes))
	}
	for _, input := range inputs {
		want := new(big.Int).Mod(new(big.Int).SetBytes(input), order).FillBytes(make([]byte, scalarBytes))
		if got := reduceWide(input).Bytes(groupOrder); !bytes.Equal(got, want) {
			t.Errorf("%x: %x, want %x", input, got, want)
		}
	}
}

func TestReceivedTextHasOneSpelling(t *testing.T) {
	raw := bytes.Repeat([]byte{0xff}, 32)
	text := b64(raw) // 43 characters and one "=": the last character has two spare bits.
	if got, err := decodeText(text, 32); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("%x, %v", got, err)
	}
	for name, bad := range map[string]string{
		"empty":           "",
		"no padding":      text[:43],
		"spare bits set":  text[:42] + "9=",
		"one byte short":  b64(raw[:31]),
		"one byte long":   b64(append(slices.Clone(raw), 0)),
		"two bytes short": b64(raw[:30]),
		"line break":      text[:20] + "\n" + text[21:],
		"break at end":    text + "\n",
		"url alphabet":    strings.Replace(text, "/", "_", 1),
	} {
		_, err := decodeText(bad, 32)
		wantError(t, name, err, ErrMessage)
	}
}

func TestStartProofRefusesMalformedRequests(t *testing.T) {
	f := newSignInFixture(t, "change-password")
	ke1 := b64(unhex(t, f.vector.Ke1Hex))
	for name, c := range map[string]struct {
		purpose      Purpose
		ke1, request string
		want         error
	}{
		"unknown purpose":           {"open-door", ke1, "", ErrPurpose},
		"purpose of the other kind": {StateWrite, ke1, "", ErrPurpose},
		"purpose of a new record":   {Register, ke1, "", ErrPurpose},
		"KE1 is no base64":          {SignIn, "?", "", ErrMessage},
		"KE1 without a point":       {SignIn, b64(make([]byte, ke1Bytes)), "", ErrMessage},
		"no request for a change":   {ChangePassword, ke1, "", ErrMessage},
		"request without a change":  {SignIn, ke1, f.request, ErrMessage},
		"request is no base64":      {ChangePassword, ke1, "?", ErrMessage},
		"request without a point":   {ChangePassword, ke1, b64(make([]byte, requestBytes)), ErrMessage},
	} {
		start, err := f.server.StartProof(c.purpose, f.vector.ServerName, f.name, f.account, c.ke1, c.request)
		wantError(t, name, err, c.want)
		if start != (ProofStart{}) {
			t.Errorf("%s: an answer came with the error", name)
		}
	}
	for _, serverName := range []ServerName{"", "Sync.example.org", "sync.example.org."} {
		start, err := f.server.StartProof(SignIn, serverName, f.name, f.account, ke1, "")
		wantError(t, "server name "+string(serverName), err, ErrServerName)
		if start != (ProofStart{}) {
			t.Error("an answer came with the error")
		}
	}
}

func TestStartProofRefusesAnAccountOfAnotherName(t *testing.T) {
	f := newSignInFixture(t, "sign-in")
	ke1 := b64(unhex(t, f.vector.Ke1Hex))
	for _, name := range []string{"bella", "", f.name + " "} {
		start, err := f.server.StartProof(SignIn, f.vector.ServerName, name, f.account, ke1, "")
		wantError(t, "account of another name", err, ErrAccount)
		if start != (ProofStart{}) {
			t.Error("an answer came with the error")
		}
	}
	if _, err := f.server.StartProof(SignIn, f.vector.ServerName, "bella", Account{}, ke1, ""); err != nil {
		t.Errorf("a name without an account: %v", err)
	}
}

func TestOnlyTheRightKE3OpensAProof(t *testing.T) {
	f := newSignInFixture(t, "sign-in")
	ticket := f.start(t).Ticket
	ke3, confirm := unhex(t, f.vector.ExpectedKe3Hex), unhex(t, f.vector.ConfirmHex)
	for i := range ke3 {
		changed := slices.Clone(ke3)
		changed[i] ^= 0x80
		opened, err := f.open(SignIn, ticket+"."+b64(changed)+"."+b64(confirm))
		wantError(t, "a changed KE3", err, ErrProof)
		if opened != nil {
			t.Fatal("a proof came with the error")
		}
	}
	for name, text := range map[string]string{
		"short KE3":          ticket + "." + b64(ke3[:31]) + "." + b64(confirm),
		"long KE3":           ticket + "." + b64(append(slices.Clone(ke3), 0)) + "." + b64(confirm),
		"no KE3":             ticket + ".." + b64(confirm),
		"short confirmation": ticket + "." + b64(ke3) + "." + b64(confirm[:31]),
		"two parts":          ticket + "." + b64(ke3),
		"four parts":         ticket + "." + b64(ke3) + "." + b64(confirm) + ".",
		"empty":              "",
		"short ticket":       ticket[4:] + "." + b64(ke3) + "." + b64(confirm),
	} {
		_, err := f.open(SignIn, text)
		wantError(t, name, err, ErrMessage)
	}
}

func TestATicketOpensForItsPurposeOnly(t *testing.T) {
	f := newSignInFixture(t, "sign-in")
	proof := f.proof(t, f.start(t).Ticket)
	for _, purpose := range proofPurposes[KindSync] {
		_, err := f.open(purpose, proof)
		if purpose == SignIn {
			wantError(t, string(purpose), err, nil)
			continue
		}
		wantError(t, string(purpose), err, ErrTicket)
	}
	for _, purpose := range []Purpose{Register, StatePermission, ""} {
		_, err := f.open(purpose, proof)
		wantError(t, string(purpose), err, ErrPurpose)
	}
}

func TestATicketOpensInItsProcessOnlyAndUnchanged(t *testing.T) {
	f, restarted := newSignInFixture(t, "sign-in"), newSignInFixture(t, "sign-in")
	ticket := f.start(t).Ticket
	_, err := restarted.open(SignIn, f.proof(t, ticket))
	wantError(t, "after a restart", err, ErrTicket)
	changed := strings.Replace(ticket, ticket[:4], "AAAA", 1)
	_, err = f.open(SignIn, f.proof(t, changed))
	wantError(t, "a changed ticket", err, ErrTicket)
}

func TestAProofExpires(t *testing.T) {
	f := newSignInFixture(t, "sign-in")
	proof := f.proof(t, f.start(t).Ticket)
	f.clock = f.clock.Add(ticketLifetime - time.Second)
	if _, err := f.open(SignIn, proof); err != nil {
		t.Errorf("a second before the end: %v", err)
	}
	f.clock = f.clock.Add(time.Second)
	_, err := f.open(SignIn, proof)
	wantError(t, "at the end", err, ErrTicket)
}

func TestAProofIsForOneActionOnly(t *testing.T) {
	f := newSignInFixture(t, "remove-device")
	opened, err := f.open(RemoveDevice, f.proof(t, f.start(t).Ticket))
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(f.vector.BodyUtf8)
	for name, c := range map[string]struct {
		target string
		body   []byte
	}{
		"another target": {strings.Repeat("0", 32), body},
		"no target":      {"", body},
		"longer body":    {f.vector.Target, append(slices.Clone(body), ' ')},
		"no body":        {f.vector.Target, []byte("x")},
	} {
		confirmed, err := opened.Confirm(c.target, c.body)
		wantError(t, name, err, ErrProof)
		if confirmed != nil {
			t.Errorf("%s: a proof came with the error", name)
		}
	}
}

func TestAProofIsForOneAccountAndItsPresentCredential(t *testing.T) {
	f := newSignInFixture(t, "sign-in")
	opened, err := f.open(SignIn, f.proof(t, f.start(t).Ticket))
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := opened.Confirm(f.vector.Target, []byte(f.vector.BodyUtf8))
	if err != nil {
		t.Fatal(err)
	}
	for name, account := range map[string]Account{
		"another account":    {ID: "account-2", Stored: f.account.Stored},
		"no account":         {Stored: f.account.Stored},
		"changed credential": {ID: f.account.ID, Stored: storedRecord{"1", madeUpRecord(t, 9)}.String()},
		"other key set":      {ID: f.account.ID, Stored: strings.Replace(f.account.Stored, "$1$1$", "$2$1$", 1)},
		"bcrypt again":       {ID: f.account.ID, Stored: "$2a$12$"},
	} {
		proof, err := confirmed.For(account)
		wantError(t, name, err, ErrTicket)
		if proof != nil {
			t.Errorf("%s: a proof came with the error", name)
		}
	}
	proof, err := confirmed.For(f.account)
	if err != nil {
		t.Fatal(err)
	}
	_, err = proof.NewStored(b64(madeUpRecord(t, 9)))
	wantError(t, "a new record outside a password change", err, ErrPurpose)
	if id, err := proof.Allows(SignIn); err != nil || id != f.account.ID {
		t.Errorf("the proof allows a sign-in of %q, %v", id, err)
	}
	for name, c := range map[string]struct {
		proof   *Proof
		purpose Purpose
	}{
		"another purpose": {proof, DeleteAccount},
		"no purpose":      {proof, ""},
		"an empty proof":  {&Proof{}, SignIn},
		"no proof":        {nil, SignIn},
	} {
		id, err := c.proof.Allows(c.purpose)
		wantError(t, name, err, ErrPurpose)
		if id != "" {
			t.Errorf("%s: an account came with the error", name)
		}
	}
	_, err = new(Proof).NewStored(b64(madeUpRecord(t, 9)))
	wantError(t, "a new record with an empty proof", err, ErrPurpose)
}

// Only a right KE3 marks a ticket, and there is no proof without the mark.
func TestAProofOpensOnlyWithItsTicketMarked(t *testing.T) {
	f := newSignInFixture(t, "sign-in")
	ticket := f.start(t).Ticket
	var marked []byte
	marks := 0
	failure := errors.New("not marked")
	mark := func(err error) func([]byte, time.Time) error {
		return func(id []byte, expires time.Time) error {
			marked = id
			marks++
			if !expires.Equal(f.clock.Add(2 * time.Minute)) {
				t.Errorf("the ticket expires at %v", expires)
			}
			return err
		}
	}
	wrong := ticket + "." + b64(make([]byte, hashBytes)) + "." + b64(unhex(t, f.vector.ConfirmHex))
	_, err := f.server.OpenProof(SignIn, wrong, mark(nil))
	wantError(t, "a wrong KE3", err, ErrProof)
	_, err = f.server.OpenProof(DeleteAccount, f.proof(t, ticket), mark(nil))
	wantError(t, "another purpose", err, ErrTicket)
	if marks != 0 {
		t.Fatalf("%d marks without a right KE3", marks)
	}

	opened, err := f.server.OpenProof(SignIn, f.proof(t, ticket), mark(failure))
	wantError(t, "a mark that fails", err, failure)
	if opened != nil {
		t.Error("a proof came with the error")
	}
	if opened, err = f.server.OpenProof(SignIn, f.proof(t, ticket), mark(nil)); err != nil || opened == nil {
		t.Fatalf("a mark that succeeds: %v", err)
	}
	if marks != 2 || len(marked) != ticketIDBytes {
		t.Errorf("%d marks, the last with an id of %d bytes", marks, len(marked))
	}
}

func TestNewRecordsAreChecked(t *testing.T) {
	f := newSignInFixture(t, "change-password")
	proof := f.prove(t, f.start(t))
	request := f.request
	start, err := f.server.StartRecord(Register, "anna", "", request)
	if err != nil {
		t.Fatal(err)
	}
	record := madeUpRecord(t, 9)
	for name, bad := range map[string]string{
		"empty":           "",
		"one byte short":  b64(record[:recordBytes-1]),
		"without a point": b64(slices.Concat(make([]byte, pointBytes), record[pointBytes:])),
	} {
		_, err := proof.NewStored(bad)
		wantError(t, "password change, "+name, err, ErrMessage)
		_, err = f.server.FinishRecord(Register, "anna", "", start.Ticket, bad)
		wantError(t, "registration, "+name, err, ErrMessage)
	}
}

func TestOnlyAWholeRecordNamesItsKeySet(t *testing.T) {
	record := madeUpRecord(t, 9)
	if id, ok := StoredKeyID("opaque1$k1$1$" + b64(record)); id != "k1" || !ok {
		t.Fatalf("%q, %v", id, ok)
	}
	for name, stored := range map[string]string{
		"empty":            "",
		"bcrypt hash":      "$2a$12$abcdefghijklmnopqrstuuF",
		"record cut short": "opaque1$k1$1$" + b64(record[:recordBytes-1]),
		"no base64":        "opaque1$k1$1$?",
		"without a point":  "opaque1$k1$1$" + b64(make([]byte, recordBytes)),
	} {
		if id, ok := StoredKeyID(stored); id != "" || ok {
			t.Errorf("%s: %q, %v", name, id, ok)
		}
	}
}

func TestATicketForANewRecordIsForWhoAskedForIt(t *testing.T) {
	f := newSignInFixture(t, "change-password") // The account service has all three purposes.
	record := b64(madeUpRecord(t, 9))
	start := func(purpose Purpose, name, holder string) string {
		t.Helper()
		start, err := f.server.StartRecord(purpose, name, holder, f.request)
		if err != nil {
			t.Fatal(err)
		}
		return start.Ticket
	}
	register, reset, upgrade := start(Register, "anna", ""), start(Reset, "anna", "token-1"), start(Upgrade, "anna", "session-1")
	for name, c := range map[string]struct {
		purpose            Purpose
		name, holder, text string
		want               error
	}{
		"register":                    {Register, "anna", "", register, nil},
		"reset":                       {Reset, "anna", "token-1", reset, nil},
		"upgrade":                     {Upgrade, "anna", "session-1", upgrade, nil},
		"register, another name":      {Register, "bella", "", register, ErrTicket},
		"reset, another name":         {Reset, "bella", "token-1", reset, ErrTicket},
		"reset, another token":        {Reset, "anna", "token-2", reset, ErrTicket},
		"reset, no token":             {Reset, "anna", "", reset, ErrTicket},
		"reset, name and token moved": {Reset, "annat", "oken-1", reset, ErrTicket},
		"upgrade, another session":    {Upgrade, "anna", "session-2", upgrade, ErrTicket},
		"upgrade as reset":            {Reset, "anna", "session-1", upgrade, ErrTicket},
		"register with a holder":      {Register, "anna", "token-1", register, ErrTicket},
		"a proof is no such purpose":  {SignIn, "anna", "", register, ErrPurpose},
		"no ticket":                   {Register, "anna", "", "", ErrMessage},
	} {
		stored, err := f.server.FinishRecord(c.purpose, c.name, c.holder, c.text, record)
		wantError(t, name, err, c.want)
		if (stored != "") != (c.want == nil) {
			t.Errorf("%s: stored %q", name, stored)
		}
	}

	f.clock = f.clock.Add(ticketLifetime)
	_, err := f.server.FinishRecord(Register, "anna", "", register, record)
	wantError(t, "expired", err, ErrTicket)
}

func TestStartRecordRefusesMalformedRequests(t *testing.T) {
	f := newSignInFixture(t, "sign-in")
	request := b64(unhex(t, readProductVectors(t).Points.AcceptedHex))
	for name, c := range map[string]struct {
		purpose               Purpose
		name, holder, request string
		want                  error
	}{
		"purpose of the other kind": {Upgrade, "anna", "session-1", request, ErrPurpose},
		"purpose of a proof":        {SignIn, "anna", "", request, ErrPurpose},
		"reset without a token":     {Reset, "anna", "", request, ErrTicket},
		"no base64":                 {Register, "anna", "", "?", ErrMessage},
		"without a point":           {Register, "anna", "", b64(make([]byte, requestBytes)), ErrMessage},
		"name too long":             {Register, strings.Repeat("a", 0x10000), "", request, ErrMessage},
	} {
		start, err := f.server.StartRecord(c.purpose, c.name, c.holder, c.request)
		wantError(t, name, err, c.want)
		if start != (RecordStart{}) {
			t.Errorf("%s: an answer came with the error", name)
		}
	}
}

// Whatever keeps an account from proving its password, the answer has the shape
// and the lengths of one that could, and its ticket proves nothing.
func TestUnusableAccountsAnswerLikeUnknownNames(t *testing.T) {
	f := newSignInFixture(t, "unknown-name")
	good := newSignInFixture(t, "sign-in").account
	want := newSignInFixture(t, "sign-in").start(t)
	damaged := storedRecord{"1", slices.Concat(make([]byte, pointBytes), make([]byte, recordBytes-pointBytes))}.String()
	change := newSignInFixture(t, "change-password")
	wantChange := change.start(t)
	if !f.server.Usable(good) {
		t.Error("an account with a record is not usable")
	}
	for name, account := range map[string]Account{
		"unknown name":       {},
		"bcrypt hash":        {ID: "a", Stored: "$2a$12$abcdefghijklmnopqrstuuF"},
		"key set gone":       {ID: "a", Stored: strings.Replace(good.Stored, "$1$1$", "$0$1$", 1)},
		"later profile":      {ID: "a", Stored: strings.Replace(good.Stored, "$1$1$", "$1$2$", 1)},
		"damaged record":     {ID: "a", Stored: damaged},
		"record, no account": {Stored: good.Stored},
	} {
		if f.server.Usable(account) {
			t.Errorf("%s: usable", name)
		}
		change.account = account
		change.account.Name = change.name
		changed := change.start(t)
		if len(changed.KE2) != len(wantChange.KE2) || len(changed.Ticket) != len(wantChange.Ticket) ||
			changed.RegistrationResponse != wantChange.RegistrationResponse || len(changed.RegistrationMAC) != len(wantChange.RegistrationMAC) {
			t.Errorf("%s: the start of a password change tells it from an account with a record", name)
		}
		f.account = account
		f.account.Name = f.name
		start := f.start(t)
		if start.KE2 != b64(unhex(t, f.vector.Ke2Hex)) {
			t.Errorf("%s: not answered from the record for unknown names", name)
		}
		if len(start.KE2) != len(want.KE2) || len(start.Ticket) != len(want.Ticket) || start.Profile != want.Profile {
			t.Errorf("%s: the lengths tell it from an account with a record", name)
		}
		plain, err := f.server.tickets.open(start.Ticket, f.server.ticketLabel(SignIn), proofTicketBytes)
		if err != nil {
			t.Fatal(err)
		}
		ticket, _ := decodeProofTicket(plain)
		if _, err := (&ConfirmedProof{&OpenedProof{ticket: ticket}}).For(account); !errors.Is(err, ErrTicket) {
			t.Errorf("%s: the ticket names the account", name)
		}
	}
}

func TestKeySetsAreChecked(t *testing.T) {
	good := KeySet{ID: "a1", OPRFSeed: make([]byte, 32), PrivateKey: bytes.Repeat([]byte{1}, 32), UnknownNameRecord: madeUpRecord(t, 7)}
	change := func(edit func(*KeySet)) []KeySet {
		set := good
		edit(&set)
		return []KeySet{good, set}
	}
	order := unhex(t, orderHex)
	for name, sets := range map[string][]KeySet{
		"none":                nil,
		"id twice":            {good, good},
		"no id":               change(func(s *KeySet) { s.ID = "" }),
		"id with a separator": change(func(s *KeySet) { s.ID = "b$c" }),
		"long id":             change(func(s *KeySet) { s.ID = strings.Repeat("b", 33) }),
		"short seed":          change(func(s *KeySet) { s.ID, s.OPRFSeed = "b", make([]byte, 31) }),
		"private key of zero": change(func(s *KeySet) { s.ID, s.PrivateKey = "b", make([]byte, 32) }),
		"private key too big": change(func(s *KeySet) { s.ID, s.PrivateKey = "b", order }),
		"private key too big by one": change(func(s *KeySet) {
			s.ID, s.PrivateKey = "b", new(big.Int).Add(new(big.Int).SetBytes(order), big.NewInt(1)).Bytes()
		}),
		"short private key": change(func(s *KeySet) { s.ID, s.PrivateKey = "b", good.PrivateKey[1:] }),
		"record without a point": change(func(s *KeySet) {
			s.ID, s.UnknownNameRecord = "b", make([]byte, recordBytes)
		}),
	} {
		_, err := NewServer(KindSync, sets)
		wantError(t, name, err, ErrKeys)
	}
	_, err := NewServer("web", []KeySet{good})
	wantError(t, "unknown kind", err, ErrKeys)

	newer := good
	newer.ID = "b"
	server, err := NewServer(KindSync, []KeySet{good, newer})
	if err != nil || server.newest != "b" || !strings.HasPrefix(server.unknown, "opaque1$b$") {
		t.Errorf("the newest set does not answer: %v", err)
	}
}

// The package is copied to another server, so it may not reach for this one's
// HTTP or storage. "bytes" and "math/big" are left out on purpose: their
// comparisons and their arithmetic take a time that depends on the values.
func TestThePackageImportsOnlyWhatItNeeds(t *testing.T) {
	allowed := []string{
		"crypto/aes", "crypto/cipher", "crypto/hkdf", "crypto/hmac", "crypto/rand", "crypto/sha256", "crypto/subtle",
		"encoding/base64", "encoding/binary", "errors", "fmt", "net/netip", "slices", "strings", "time",
		"filippo.io/bigmod", "filippo.io/nistec",
	}
	for name, file := range sourceFiles(t) {
		parsed, err := parser.ParseFile(token.NewFileSet(), name, file, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range parsed.Imports {
			if path := strings.Trim(spec.Path.Value, `"`); !slices.Contains(allowed, path) {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
}

// sourceFiles are the files of the package without its tests.
func sourceFiles(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, entry := range entries {
		if name := entry.Name(); strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			raw, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			files[name] = strings.ReplaceAll(string(raw), "\r\n", "\n")
		}
	}
	return files
}
