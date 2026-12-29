package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"slices"
	"testing"

	"github.com/ovumcy/ovumcy-sync-community/internal/registry/registrytest"
)

type headerLogPayload struct {
	Newest  *int64   `json:"newest"`
	Headers []string `json:"headers"`
}

func readHeaderLog(t *testing.T, handler http.Handler, path, token string) headerLogPayload {
	t.Helper()
	response := performJSONRequest(t, handler, http.MethodGet, path, nil, token, http.StatusOK)
	if got := response.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("%s: Cache-Control = %q", path, got)
	}
	var payload headerLogPayload
	decodeResponse(t, response.Body.Bytes(), &payload)
	if payload.Headers == nil {
		t.Fatalf("%s: headers is null", path)
	}
	return payload
}

// recordOf is the header record of a v5 envelope, as section 2.5 of the
// protocol lays it out.
func recordOf(envelope []byte) string {
	ciphertext := sha256.Sum256(envelope[110 : len(envelope)-64])
	return base64.StdEncoding.EncodeToString(slices.Concat(envelope[:110], ciphertext[:], envelope[len(envelope)-64:]))
}

// Both routes that store a backup add its record, a join without one adds
// none, and the stored backup is returned as it came. A start-over begins anew.
func TestTheHeaderLogFollowsTheStoredBackups(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{})
	stranger := registerAccountFrom(t, f.handler, "stranger@example.com", "203.0.113.9:4000")
	requireLog := func(token string, want ...string) {
		t.Helper()
		log := readHeaderLog(t, f.handler, "/sync/header-log", token)
		if !slices.Equal(log.Headers, want) || (log.Newest == nil) != (len(want) == 0) {
			t.Fatalf("log = %+v, want %v", log, want)
		}
		if log.Newest == nil {
			return
		}
		record, err := base64.StdEncoding.DecodeString(want[len(want)-1])
		if err != nil || *log.Newest != int64(binary.BigEndian.Uint64(record[22:])) { // #nosec G115 -- a test's own counter
			t.Fatalf("newest = %d, %v", *log.Newest, err)
		}
	}
	requireLog(f.owner.SessionToken)

	first := f.ledger.Envelope(f.device, 1)
	f.post(t, with(stateChange(f.ledger, f.device, 1, f.ledger.Entries...), map[string]any{"blob": blobJSON(6, 1, first)}), http.StatusOK)
	second := f.ledger.Envelope(f.device, 2)
	performJSONRequest(t, f.handler, http.MethodPut, "/sync/blob",
		replacing(blobJSON(6, 2, second), 1, f.checksum(t)), f.owner.SessionToken, http.StatusOK)
	requireLog(f.owner.SessionToken, recordOf(first), recordOf(second))
	requireLog(stranger)

	var stored struct {
		Ciphertext string `json:"ciphertext_base64"`
	}
	decodeResponse(t, performJSONRequest(t, f.handler, http.MethodGet, "/sync/blob", nil, f.owner.SessionToken, http.StatusOK).Body.Bytes(), &stored)
	if body, err := base64.StdEncoding.DecodeString(stored.Ciphertext); err != nil || !bytes.Equal(body, second) {
		t.Fatalf("the stored backup differs from the upload: %v", err)
	}

	f.refuse(t, http.MethodPut, "/sync/blob",
		replacing(blobJSON(6, 2, second), 1, f.checksum(t)), http.StatusConflict, "stale_generation")

	head := f.ledger.Newest().HashHex()
	entry := f.ledger.AddDevice(f.device, registrytest.NewDevice())
	f.post(t, map[string]any{
		"operation": "append", "entries": signedJSON(entry), "deliveries": signedJSON(f.ledger.DeliverAll(f.device)...),
		"expected_registry_hash": head, "expected_generation": 2,
	}, http.StatusOK)
	requireLog(f.owner.SessionToken, recordOf(first), recordOf(second))

	fresh := registrytest.NewLedger(registrytest.NewPhrase(), f.device)
	again := fresh.Envelope(f.device, 1)
	change := with(stateChange(fresh, f.device, 1, fresh.Entries...), map[string]any{"blob": blobJSON(6, 1, again)})
	f.post(t, startOver(change, f.ledger.Newest().HashHex(), 2, f.checksum(t), ownerPassword), http.StatusOK)
	requireLog(f.owner.SessionToken, recordOf(again))
}

func TestAProtocolOneAccountHasNoHeaderLog(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{}).storeProtocolOneBackup(t)
	if log := readHeaderLog(t, f.handler, "/sync/header-log", f.owner.SessionToken); log.Newest != nil || len(log.Headers) != 0 {
		t.Fatalf("log = %+v", log)
	}
}

// A full log is read whole by following the counters.
func TestTheHeaderLogIsReadInPages(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{})
	f.exec(t, `WITH RECURSIVE counters(counter) AS (SELECT 101 UNION ALL SELECT counter + 1 FROM counters WHERE counter < 1124)
		INSERT INTO backup_headers (account_id, counter, record) SELECT '`+f.owner.AccountID+`', counter, zeroblob(206) FROM counters`)
	for path, want := range map[string]int{
		"/sync/header-log":                   512,
		"/sync/header-log?from_counter=613":  512,
		"/sync/header-log?from_counter=1100": 25,
		"/sync/header-log?from_counter=1125": 0,
	} {
		log := readHeaderLog(t, f.handler, path, f.owner.SessionToken)
		if len(log.Headers) != want || log.Newest == nil || *log.Newest != 1124 {
			t.Fatalf("%s: %d records, newest %v", path, len(log.Headers), log.Newest)
		}
	}
}
