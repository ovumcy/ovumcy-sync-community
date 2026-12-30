package opaque

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// removal takes one check out of the source: from stands in the file once and
// becomes to.
type removal struct{ name, file, from, to string }

// removals are the checks of the server, one by one. The list is kept by hand:
// a new check on a received value gets a row here. That a ticket is marked once
// only is the caller's check, and its test is with the table of used tickets.
var removals = []removal{
	{"length of a message", "suite.go", "if err != nil || len(raw) != size {", "if err != nil {"},
	{"one spelling of a text", "suite.go", "if base64.StdEncoding.EncodeToString(raw) != text {", "if false {"},
	{"length of KE1", "protocol.go", "if len(ke1) != ke1Bytes {", "if false {"},
	{"length of a record at sign-in", "protocol.go", "if len(record) != recordBytes {\n\t\treturn nil,", "if len(record) < recordBytes {\n\t\treturn nil,"},
	{"length of a record at registration", "protocol.go", "if len(record) != recordBytes {\n\t\treturn ErrMessage", "if len(record) < recordBytes {\n\t\treturn ErrMessage"},
	{"length fields of the transcript", "suite.go", "if len(value) > maxPrefixed {", "if false {"},
	{"length of a name", "protocol.go", "if len(credentialIdentifier) > maxPrefixed {", "if false {"},

	{"33 bytes of a point", "suite.go", "if len(encoded) != pointBytes {", "if false {"},
	{"point of the curve", "suite.go", "\tif err != nil {\n\t\treturn nil, ErrMessage\n\t}\n\treturn point, nil", "\tif err != nil {\n\t\tpoint = nistec.NewP256Point().SetGenerator()\n\t}\n\treturn point, nil"},
	{"blinded element", "protocol.go", "blinded, err := decodePoint(request)", "blinded, err := anyPoint(request)"},
	{"client key share", "protocol.go", "clientShare, err := decodePoint(ke1[pointBytes+nonceBytes:])", "clientShare, err := anyPoint(ke1[pointBytes+nonceBytes:])"},
	{"client key at sign-in", "protocol.go", "clientKey, err := decodePoint(record[:pointBytes])", "clientKey, err := anyPoint(record[:pointBytes])"},
	{"client key at registration", "protocol.go", "_, err := decodePoint(record[:pointBytes])", "_, err := anyPoint(record[:pointBytes])"},
	{"shared secret is not the identity", "suite.go", "if err != nil || product.IsInfinity() == 1 {", "if err != nil {"},

	{"kind and purpose of a ticket", "ticket.go", "t.aead.Open(nil, nil, sealed, []byte(label))", "openAnyLabel(t.aead, sealed)"},
	{"purpose of a proof", "server.go", "if !slices.Contains(proofPurposes[s.kind], purpose) {\n\t\treturn nil, ErrPurpose", "if false {\n\t\treturn nil, ErrPurpose"},
	{"purpose at the start of a proof", "server.go", "if !slices.Contains(proofPurposes[s.kind], purpose) {\n\t\treturn ProofStart{}, ErrPurpose", "if false {\n\t\treturn ProofStart{}, ErrPurpose"},
	{"server name at the start of a proof", "server.go", "if _, err := ParseServerName(string(serverName)); err != nil {", "if _, err := ParseServerName(string(serverName)); err != nil && false {"},
	{"one spelling of a server name", "servername.go", "if err != nil || string(name) != text {", "if err != nil {"},
	{"characters of a server name", "servername.go", "if label == \"\" || strings.ContainsFunc(label, notInName) {", "if label == \"\" {"},
	{"length of a server name", "servername.go", "if bracketed || len(name) > maxServerName {", "if bracketed {"},
	{"purpose of a new record", "server.go", "if !slices.Contains(recordPurposes[s.kind], purpose) {", "if false {"},
	{"expiry of a proof", "server.go", "if !s.now().Before(expires) {\n\t\treturn nil, ErrTicket", "if false {\n\t\treturn nil, ErrTicket"},
	{"account of a proof", "server.go", "if !equal(p.opened.ticket.account, digest(account.ID)) {", "if false {"},
	{"credential unchanged", "server.go", "if !equal(p.opened.ticket.credential, digest(account.Stored)) {", "if false {"},
	{"KE3", "server.go", "if !equal(ticket.ke3, ke3) {", "if len(ke3) == 0 {"},
	{"confirmation", "server.go", "if !equal(confirmation(p.ticket.sessionKey, p.purpose, target, body), p.confirmation) {", "if false {"},
	{"ticket marked as used", "server.go", "if err := mark(ticket.id, expires); err != nil {", "if err := mark(ticket.id, expires); err != nil && false {"},
	{"name of the account at the start", "server.go", "if account.ID != \"\" && account.Name != name {", "if false {"},
	{"purpose of an action", "server.go", "p.opened == nil || p.opened.purpose != purpose {", "p.opened == nil {"},
	{"an empty proof", "server.go", "if p == nil || p.opened == nil || p.opened.purpose != purpose {", "if p == nil || p.opened != nil && p.opened.purpose != purpose {"},
	{"new record only in a password change", "server.go", "if _, err := p.Allows(ChangePassword); err != nil {", "if _, err := p.Allows(ChangePassword); err != nil && p.opened == nil {"},

	{"expiry of a ticket for a new record", "server.go", "if !s.now().Before(expires) {\n\t\treturn \"\", ErrTicket", "if expires.IsZero() {\n\t\treturn \"\", ErrTicket"},
	{"name and holder of a new record", "server.go", "if !equal(opened.claim, claimDigest(name, holder)) {", "if false {"},
	{"a holder where one is due", "server.go", "if (purpose == Register) != (holder == \"\") {", "if false {"},
	{"a new record at the end", "server.go", "if err := checkRecord(raw); err != nil {", "if false {"},

	{"parts of a proof", "ticket.go", "if len(parts) != 3 {", "if len(parts) < 3 {"},
	{"a request in a password change only", "server.go", "if (purpose == ChangePassword) != (registrationRequest != \"\") {", "if false {"},
	{"key set of a stored record", "server.go", "; ok && account.ID != \"\" {", "; (ok || true) && account.ID != \"\" {"},
	{"an account for a stored record", "server.go", "; ok && account.ID != \"\" {", "; ok {"},
	{"a damaged stored record", "server.go", "parseStoredRecord(account.Stored); err == nil {", "parseStoredRecord(account.Stored); err == nil || true {"},
	{"unknown names have no account", "server.go", "\tif known {\n", "\tif known || true {\n"},
	{"private key below the group order", "suite.go", "bigmod.NewNat().SetBytes(encoded, groupOrder)", "bigmod.NewNat().SetOverflowingBytes(encoded, groupOrder)"},
}

// The replacements above call these. They stand in no product file.
const removalHelpers = `package opaque

import (
	"crypto/cipher"
	"filippo.io/nistec"
)

func anyPoint(encoded []byte) (*nistec.P256Point, error) {
	if point, err := decodePoint(encoded); err == nil {
		return point, nil
	}
	return nistec.NewP256Point().SetGenerator(), nil
}

func openAnyLabel(aead cipher.AEAD, sealed []byte) ([]byte, error) {
	var err error
	for _, kind := range []Kind{KindSync, KindAccount} {
		s := &Server{kind: kind}
		for _, purposes := range [][]Purpose{proofPurposes[kind], recordPurposes[kind]} {
			for _, purpose := range purposes {
				var plain []byte
				if plain, err = aead.Open(nil, nil, sealed, []byte(s.ticketLabel(purpose))); err == nil {
					return plain, nil
				}
			}
		}
	}
	return nil, err
}
`

const insideRemoval = "OVUMCY_OPAQUE_CHECK_REMOVED"

// TestEveryCheckIsMissedWhenItIsTakenOut runs the tests of this package once
// for each check, with that check alone taken out, and expects a failed test.
// The source on disk stays as it is: the go command gets the changed file as an
// overlay.
func TestEveryCheckIsMissedWhenItIsTakenOut(t *testing.T) {
	if os.Getenv(insideRemoval) != "" {
		t.Skip("already inside a run with a check taken out")
	}
	if testing.Short() {
		t.Skip("compiles the package once for each check")
	}
	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	files := sourceFiles(t)
	run := func(t *testing.T, changed map[string]string) string {
		t.Helper()
		temporary, replace := t.TempDir(), map[string]string{}
		for name, content := range changed {
			path := filepath.Join(temporary, name)
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			replace[filepath.Join(directory, name)] = path
		}
		overlay, err := json.Marshal(map[string]any{"Replace": replace})
		if err != nil {
			t.Fatal(err)
		}
		overlayPath := filepath.Join(temporary, "overlay.json")
		if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
			t.Fatal(err)
		}
		command := exec.Command("go", "test", "-vet=off", "-count=1", "-overlay", overlayPath, ".")
		command.Env = append(os.Environ(), insideRemoval+"=1")
		out, err := command.CombinedOutput()
		if _, failed := err.(*exec.ExitError); err != nil && !failed {
			t.Fatal(err)
		}
		return string(out)
	}

	t.Run("nothing taken out", func(t *testing.T) {
		t.Parallel()
		if out := run(t, map[string]string{"removal_helpers.go": removalHelpers}); !strings.HasPrefix(out, "ok") {
			t.Fatalf("the unchanged package fails:\n%s", out)
		}
	})
	for _, r := range removals {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()
			if n := strings.Count(files[r.file], r.from); n != 1 {
				t.Fatalf("%d places in %s read %q, want 1", n, r.file, r.from)
			}
			changed := strings.Replace(files[r.file], r.from, r.to, 1)
			out := run(t, map[string]string{r.file: changed, "removal_helpers.go": removalHelpers})
			if !strings.Contains(out, "--- FAIL: Test") {
				t.Errorf("no test fails without it:\n%s", out)
			}
		})
	}
}
