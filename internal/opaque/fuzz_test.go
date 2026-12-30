package opaque

import (
	"bytes"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

// Fuzz targets for every message that arrives. Each compares with a second
// decoder: what is accepted has to be a point for crypto/elliptic too, and the
// text has to encode back to itself. The file uses no helper of the other test
// files, because the native fuzz build compiles it alone.

const fuzzPoint = "\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05"

func fuzzServer(f *testing.F) *Server {
	f.Helper()
	record := append([]byte(fuzzPoint), bytes.Repeat([]byte{7}, recordBytes-pointBytes)...)
	server, err := NewServer(KindSync, []KeySet{{
		ID: "1", OPRFSeed: bytes.Repeat([]byte{1}, 32), PrivateKey: bytes.Repeat([]byte{2}, 32), UnknownNameRecord: record,
	}})
	if err != nil {
		f.Fatal(err)
	}
	now := time.Now()
	server.now = func() time.Time { return now } // A long run must not outlive its ticket.
	return server
}

func isPoint(raw []byte) bool {
	x, _ := elliptic.UnmarshalCompressed(elliptic.P256(), raw)
	return x != nil
}

// canonical is text decoded, when it is the one spelling of size bytes.
func canonical(text string, size int) ([]byte, bool) {
	raw, err := base64.StdEncoding.DecodeString(text)
	return raw, err == nil && len(raw) == size && base64.StdEncoding.EncodeToString(raw) == text
}

func FuzzOpaqueStartRecord(f *testing.F) {
	server := fuzzServer(f)
	f.Add("anna", base64.StdEncoding.EncodeToString([]byte(fuzzPoint)))
	f.Add("", "")
	f.Fuzz(func(t *testing.T, name, request string) {
		start, err := server.StartRecord(Register, name, "", request)
		raw, ok := canonical(request, requestBytes)
		if want := ok && isPoint(raw) && len("ovumcy/v2/opaque-name/"+name) <= 0xffff; want != (err == nil) {
			t.Fatalf("accepted %v, want %v: %v", err == nil, want, err)
		}
		if err != nil {
			if !errors.Is(err, ErrMessage) {
				t.Fatal(err)
			}
			return
		}
		response, ok := canonical(start.RegistrationResponse, responseBytes)
		if !ok || !isPoint(response[:pointBytes]) || !isPoint(response[pointBytes:]) {
			t.Fatalf("response %q", start.RegistrationResponse)
		}
	})
}

func FuzzOpaqueStartProof(f *testing.F) {
	server := fuzzServer(f)
	f.Add(base64.StdEncoding.EncodeToString([]byte(fuzzPoint+string(make([]byte, nonceBytes))+fuzzPoint)), base64.StdEncoding.EncodeToString([]byte(fuzzPoint)))
	f.Add("", "")
	f.Fuzz(func(t *testing.T, ke1, request string) {
		start, err := server.StartProof(ChangePassword, "sync.example.org", "anna", Account{}, ke1, request)
		first, ok1 := canonical(ke1, ke1Bytes)
		second, ok2 := canonical(request, requestBytes)
		want := ok1 && ok2 && isPoint(first[:pointBytes]) && isPoint(first[pointBytes+nonceBytes:]) && isPoint(second)
		if want != (err == nil) {
			t.Fatalf("accepted %v, want %v: %v", err == nil, want, err)
		}
		if err != nil {
			return
		}
		ke2, ok := canonical(start.KE2, ke2Bytes)
		if !ok || !isPoint(ke2[:pointBytes]) || !isPoint(ke2[ke2Bytes-hashBytes-pointBytes:ke2Bytes-hashBytes]) {
			t.Fatalf("KE2 %q", start.KE2)
		}
	})
}

func FuzzOpaqueOpenProof(f *testing.F) {
	server := fuzzServer(f)
	start, err := server.StartProof(SignIn, "sync.example.org", "anna", Account{}, base64.StdEncoding.EncodeToString([]byte(fuzzPoint+string(make([]byte, nonceBytes))+fuzzPoint)), "")
	if err != nil {
		f.Fatal(err)
	}
	hash := base64.StdEncoding.EncodeToString(make([]byte, hashBytes))
	f.Add(start.Ticket + "." + hash + "." + hash)
	f.Add("..")
	f.Add("")
	f.Fuzz(func(t *testing.T, text string) {
		// Nobody here knows the KE3 of a ticket, so nothing may open.
		opened, err := server.OpenProof(SignIn, text, func([]byte, time.Time) error { return nil })
		if err == nil || opened != nil {
			t.Fatalf("opened %q", text)
		}
	})
}

func FuzzOpaqueFinishRecord(f *testing.F) {
	server := fuzzServer(f)
	start, err := server.StartRecord(Register, "anna", "", base64.StdEncoding.EncodeToString([]byte(fuzzPoint)))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(start.Ticket, base64.StdEncoding.EncodeToString(append([]byte(fuzzPoint), make([]byte, recordBytes-pointBytes)...)))
	f.Add("", "")
	f.Fuzz(func(t *testing.T, ticket, record string) {
		stored, err := server.FinishRecord(Register, "anna", "", ticket, record)
		raw, ok := canonical(record, recordBytes)
		want := ticket == start.Ticket && ok && isPoint(raw[:pointBytes])
		if want != (err == nil) {
			t.Fatalf("accepted %v, want %v: %v", err == nil, want, err)
		}
		if err == nil && stored != "opaque1$1$1$"+record {
			t.Fatalf("stored %q", stored)
		}
	})
}

func FuzzOpaqueStoredRecord(f *testing.F) {
	f.Add("opaque1$1$1$" + base64.StdEncoding.EncodeToString(append([]byte(fuzzPoint), make([]byte, recordBytes-pointBytes)...)))
	f.Add("$2a$12$abcdefghijklmnopqrstuuF")
	f.Fuzz(func(t *testing.T, text string) {
		parsed, err := parseStoredRecord(text)
		if err == nil && (parsed.String() != text || !isPoint(parsed.record[:pointBytes])) {
			t.Fatalf("%q reads as %q", text, parsed.String())
		}
	})
}
