package api

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry/registrytest"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

const ownerPassword = "correct horse battery staple"

func signedJSON(objects ...registry.Signed) []map[string]any {
	encoded := make([]map[string]any, 0, len(objects))
	for _, object := range objects {
		entry := map[string]any{"body": base64.StdEncoding.EncodeToString(object.Body), "sig": object.Sig}
		if object.Cosig != "" {
			entry["cosig"] = object.Cosig
		}
		encoded = append(encoded, entry)
	}
	return encoded
}

func blobJSON(schemaVersion int, generation int64, ciphertext []byte) map[string]any {
	checksum := sha256.Sum256(ciphertext)
	return map[string]any{
		"schema_version":    schemaVersion,
		"generation":        generation,
		"checksum_sha256":   hex.EncodeToString(checksum[:]),
		"ciphertext_base64": base64.StdEncoding.EncodeToString(ciphertext),
	}
}

// stateChange is a state write that brings entries with everything the newest
// entry of ledger needs: a delivery for every device, a recovery package and a
// blob at generation, all made by author. It expects an empty account.
func stateChange(ledger *registrytest.Ledger, author registrytest.Party, generation int64, entries ...registry.Signed) map[string]any {
	return map[string]any{
		"operation":                "append",
		"entries":                  signedJSON(entries...),
		"deliveries":               signedJSON(ledger.DeliverAll(author)...),
		"recovery_package":         signedJSON(ledger.Deliver(author, registry.Recovery))[0],
		"blob":                     blobJSON(6, generation, ledger.Envelope(author, generation)),
		"expected_registry_hash":   nil,
		"expected_generation":      0,
		"expected_checksum_sha256": nil,
	}
}

// replacing returns body naming the backup it replaces; a nil checksum is sent
// as null.
func replacing(body map[string]any, expectedGeneration int64, expectedChecksum any) map[string]any {
	changed := maps.Clone(body)
	changed["expected_generation"] = expectedGeneration
	changed["expected_checksum_sha256"] = expectedChecksum
	return changed
}

// with returns body changed by the given members; a nil value removes one.
func with(body map[string]any, members map[string]any) map[string]any {
	changed := maps.Clone(body)
	for name, value := range members {
		if value == nil {
			delete(changed, name)
			continue
		}
		changed[name] = value
	}
	return changed
}

func startOver(change map[string]any, expectedHash any, expectedGeneration int64, expectedChecksum any, password string) map[string]any {
	changed := replacing(change, expectedGeneration, expectedChecksum)
	changed["operation"] = "start_over"
	changed["expected_registry_hash"] = expectedHash
	changed["current_password"] = password
	return changed
}

// syncState is everything the account's sync routes return, for a byte
// comparison.
func syncState(t *testing.T, handler http.Handler, token string) string {
	t.Helper()
	var state strings.Builder
	for _, path := range []string{"/sync/registry", "/sync/recovery-package", "/sync/recovery-key", "/sync/blob", "/sync/header-log"} {
		response := serveJSON(t, handler, http.MethodGet, path, nil, token)
		if response.Code != http.StatusOK && response.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d", path, response.Code)
		}
		fmt.Fprintf(&state, "%s %d %s\n", path, response.Code, response.Body.String())
	}
	return state.String()
}

type stateFixture struct {
	handler http.Handler
	store   *db.Store
	dbPath  string
	owner   registerPayload
	device  registrytest.Party
	ledger  *registrytest.Ledger
}

// newStateFixture registers an account that has stored nothing yet, and a
// device with a registry to store.
func newStateFixture(t *testing.T, options serverTestOptions) *stateFixture {
	t.Helper()
	store, dbPath := newFileBackedTestStore(t)
	options.store = store
	if options.authRateLimitCount == 0 {
		options.authRateLimitCount = 1000
	}
	handler := newTestServerWithOptions(t, options)
	device := registrytest.NewDevice()
	return &stateFixture{
		handler: handler, store: store, dbPath: dbPath, owner: registerOwner(t, handler),
		device: device, ledger: registrytest.NewLedger(registrytest.NewPhrase(), device),
	}
}

func (f *stateFixture) post(t *testing.T, body map[string]any, wantStatus int) *httptest.ResponseRecorder {
	t.Helper()
	return performJSONRequest(t, f.handler, http.MethodPost, "/sync/state", body, f.owner.SessionToken, wantStatus)
}

// checksum is the stored backup's, nil without one.
func (f *stateFixture) checksum(t *testing.T) any {
	t.Helper()
	response := serveJSON(t, f.handler, http.MethodGet, "/sync/blob", nil, f.owner.SessionToken)
	if response.Code == http.StatusNotFound {
		return nil
	}
	var stored struct {
		ChecksumSHA256 string `json:"checksum_sha256"`
	}
	decodeResponse(t, response.Body.Bytes(), &stored)
	if response.Code != http.StatusOK || stored.ChecksumSHA256 == "" {
		t.Fatalf("GET /sync/blob = %d %s", response.Code, response.Body.String())
	}
	return stored.ChecksumSHA256
}

// setUp stores the genesis with a first blob at generation 1.
func (f *stateFixture) setUp(t *testing.T) *stateFixture {
	t.Helper()
	f.post(t, stateChange(f.ledger, f.device, 1, f.ledger.Entries...), http.StatusOK)
	return f
}

func (f *stateFixture) storeProtocolOneBackup(t *testing.T) *stateFixture {
	t.Helper()
	body := map[string]any{
		"recovery_key":     map[string]any{},
		"blob":             blobJSON(5, 40, []byte("protocol 1 backup")),
		"current_password": ownerPassword, "expected_generation": 0,
	}
	for name, value := range recoveryKeyBody(strings.Repeat("c", 16), nil) {
		body["recovery_key"].(map[string]any)[name] = value
	}
	performJSONRequest(t, f.handler, http.MethodPut, "/sync/rekey", body, f.owner.SessionToken, http.StatusOK)
	return f
}

// refuse sends body and requires the refusal and an unchanged account.
func (f *stateFixture) refuse(t *testing.T, method, path string, body map[string]any, wantStatus int, wantKey string) {
	t.Helper()
	before := syncState(t, f.handler, f.owner.SessionToken)
	response := performJSONRequest(t, f.handler, method, path, body, f.owner.SessionToken, wantStatus)
	expectErrorKey(t, response.Body.Bytes(), wantKey)
	if after := syncState(t, f.handler, f.owner.SessionToken); after != before {
		t.Fatalf("a refused request changed the account\nbefore: %s\nafter: %s", before, after)
	}
}

func (f *stateFixture) exec(t *testing.T, statements ...string) {
	t.Helper()
	raw, err := sql.Open("sqlite", f.dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = raw.Close() }()
	for _, statement := range append([]string{`PRAGMA busy_timeout = 5000`}, statements...) {
		if _, err := raw.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
}

func (f *stateFixture) loseSyncState(t *testing.T) {
	t.Helper()
	f.exec(t, `DELETE FROM device_registry_entries`, `DELETE FROM epoch_key_deliveries`,
		`DELETE FROM recovery_packages_v2`, `DELETE FROM encrypted_blobs`, `DELETE FROM backup_headers`)
}

func requireStored(t *testing.T, f *stateFixture, response *httptest.ResponseRecorder, generation int64) {
	t.Helper()
	var written stateWriteResponse
	decodeResponse(t, response.Body.Bytes(), &written)
	newest := f.ledger.Newest()
	if written.Newest.Seq != newest.Seq || written.Newest.EntryHash != newest.HashHex() || written.Generation != generation {
		t.Fatalf("answer %#v does not name the newest entry and generation %d", written, generation)
	}
	page := readRegistry(t, f.handler, "/sync/registry", f.owner.SessionToken)
	if len(page.Entries) != len(f.ledger.Entries) {
		t.Fatalf("%d entries stored, want %d", len(page.Entries), len(f.ledger.Entries))
	}
	for seq, entry := range page.Entries {
		if entry["body"] != base64.StdEncoding.EncodeToString(f.ledger.Entries[seq].Body) ||
			entry["sig"] != f.ledger.Entries[seq].Sig || entry["cosig"] != f.ledger.Entries[seq].Cosig {
			t.Fatalf("entry %d is not stored byte for byte", seq)
		}
	}
	for _, device := range newest.Devices {
		performJSONRequest(t, f.handler, http.MethodGet, "/sync/registry/delivery?device_id="+device.DeviceID, nil, f.owner.SessionToken, http.StatusOK)
	}
	var stored struct {
		Generation int64 `json:"generation"`
	}
	decodeResponse(t, performJSONRequest(t, f.handler, http.MethodGet, "/sync/blob", nil, f.owner.SessionToken, http.StatusOK).Body.Bytes(), &stored)
	if stored.Generation != generation {
		t.Fatalf("stored generation %d, want %d", stored.Generation, generation)
	}
}

func requireRecoveryKeyID(t *testing.T, f *stateFixture, phrase registrytest.Party) {
	t.Helper()
	var wrapped struct {
		RecoveryKeyID string `json:"recovery_key_id"`
	}
	decodeResponse(t, performJSONRequest(t, f.handler, http.MethodGet, "/sync/recovery-package", nil, f.owner.SessionToken, http.StatusOK).Body.Bytes(), &wrapped)
	if wrapped.RecoveryKeyID != registry.RecoveryKeyID(phrase.KEMPK) {
		t.Fatalf("recovery package for key %q", wrapped.RecoveryKeyID)
	}
}

// On an account that has stored nothing a session alone stores the first
// entry; every later change needs a listed device's signature and no password.
func TestStateWritesFromSetupToRotation(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{})
	genesis := stateChange(f.ledger, f.device, 1, f.ledger.Entries...)
	requireStored(t, f, f.post(t, genesis, http.StatusOK), 1)
	requireRecoveryKeyID(t, f, f.ledger.Phrase)

	// A second device joins: no new epoch, so its delivery is all it brings.
	second := registrytest.NewDevice()
	expected := f.ledger.Newest().HashHex()
	added := f.ledger.AddDevice(f.device, second)
	requireStored(t, f, f.post(t, map[string]any{
		"operation": "append", "entries": signedJSON(added),
		"deliveries":             signedJSON(f.ledger.DeliverAll(f.device)...),
		"expected_registry_hash": expected, "expected_generation": 1,
	}, http.StatusOK), 1)

	performJSONRequest(t, f.handler, http.MethodPut, "/sync/blob",
		replacing(blobJSON(6, 2, f.ledger.Envelope(second, 2)), 1, f.checksum(t)), f.owner.SessionToken, http.StatusOK)

	expected = f.ledger.Newest().HashHex()
	removal := f.ledger.Revoke(f.device, second)
	requireStored(t, f, f.post(t, with(stateChange(f.ledger, f.device, 3, removal), map[string]any{
		"expected_registry_hash": expected, "expected_generation": 2, "expected_checksum_sha256": f.checksum(t),
	}), http.StatusOK), 3)
	performJSONRequest(t, f.handler, http.MethodGet, "/sync/registry/delivery?device_id="+second.ID, nil, f.owner.SessionToken, http.StatusNotFound)

	// The removed device can no longer write a backup.
	f.refuse(t, http.MethodPut, "/sync/blob",
		replacing(blobJSON(6, 4, f.ledger.Envelope(second, 4)), 3, f.checksum(t)), http.StatusConflict, "blob_registry_mismatch")
}

// TOTP changes nothing for a first entry: there is nothing to replace yet.
func TestFirstEntryNeedsNoCodeOnAnEnrolledAccount(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{enableTOTP: true, authRateLimitCount: 100})
	token, _, _ := enrollOwnerOverHTTP(t, handler)
	device := registrytest.NewDevice()
	ledger := registrytest.NewLedger(registrytest.NewPhrase(), device)
	performJSONRequest(t, handler, http.MethodPost, "/sync/state", stateChange(ledger, device, 1, ledger.Entries...), token, http.StatusOK)
}

func TestAStolenSessionCannotChangeAListedAccount(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{}).setUp(t)
	thief := registrytest.NewDevice()
	head := f.ledger.Newest().HashHex()
	stored := f.checksum(t)
	expectOne := map[string]any{"expected_generation": 1, "expected_checksum_sha256": stored}

	f.refuse(t, http.MethodPut, "/sync/blob", with(blobJSON(5, 2, []byte("protocol 1 blob")), expectOne), http.StatusConflict, "protocol_2_required")
	f.refuse(t, http.MethodPut, "/sync/blob", with(blobJSON(6, 2, []byte("no envelope")), expectOne), http.StatusBadRequest, "invalid_blob")
	f.refuse(t, http.MethodPut, "/sync/blob", with(blobJSON(6, 2, f.ledger.Envelope(thief, 2)), expectOne), http.StatusConflict, "blob_registry_mismatch")
	// The listed device's own older blob does not fit another generation.
	f.refuse(t, http.MethodPut, "/sync/blob", with(blobJSON(6, 2, f.ledger.Envelope(f.device, 1)), expectOne), http.StatusBadRequest, "invalid_blob")

	// Protocol 1 packages are refused with the right password too.
	password := map[string]string{"current_password": ownerPassword}
	f.refuse(t, http.MethodPut, "/sync/recovery-key", recoveryKeyBody(strings.Repeat("d", 16), password), http.StatusConflict, "protocol_2_required")
	f.refuse(t, http.MethodPut, "/sync/rekey", map[string]any{
		"recovery_key": recoveryKeyBody(strings.Repeat("d", 16), nil), "blob": blobJSON(5, 2, []byte("x")),
		"expected_generation": 1, "current_password": ownerPassword,
	}, http.StatusConflict, "protocol_2_required")

	// It signs an entry with its own key, naming itself or the listed device.
	forged := *f.ledger
	entry := forged.AddDevice(thief, registrytest.NewDevice())
	write := map[string]any{"operation": "append", "entries": signedJSON(entry), "expected_registry_hash": head, "expected_generation": 1}
	f.refuse(t, http.MethodPost, "/sync/state", write, http.StatusBadRequest, "invalid_registry_entry")
	posing := thief
	posing.ID = f.device.ID
	forged = *f.ledger
	write["entries"] = signedJSON(forged.AddDevice(posing, registrytest.NewDevice()))
	f.refuse(t, http.MethodPost, "/sync/state", write, http.StatusBadRequest, "invalid_registry_entry")

	// A start-over takes the password, and says so before it judges anything.
	planted := registrytest.NewLedger(registrytest.NewPhrase(), thief)
	for _, guess := range []string{"", "not the password"} {
		f.refuse(t, http.MethodPost, "/sync/state",
			startOver(stateChange(planted, thief, 1, planted.Entries...), head, 1, stored, guess), http.StatusUnauthorized, "invalid_current_password")
	}
}

func TestAStolenSessionCannotPlantAFirstEntryOverAProtocolOneBackup(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{}).storeProtocolOneBackup(t)
	change := stateChange(f.ledger, f.device, 41, f.ledger.Entries...)
	stored := f.checksum(t)
	f.refuse(t, http.MethodPost, "/sync/state", replacing(change, 40, stored), http.StatusConflict, "start_over_required")
	f.refuse(t, http.MethodPost, "/sync/state", startOver(change, nil, 40, stored, ""), http.StatusUnauthorized, "invalid_current_password")
}

func TestStartOverReplacesWhateverIsStored(t *testing.T) {
	for name, seed := range map[string]struct {
		prepare    func(t *testing.T, f *stateFixture)
		generation int64
	}{
		"nothing":                 {func(*testing.T, *stateFixture) {}, 0},
		"a protocol 1 backup":     {func(t *testing.T, f *stateFixture) { f.storeProtocolOneBackup(t) }, 40},
		"a registry":              {func(t *testing.T, f *stateFixture) { f.setUp(t) }, 1},
		"an unreadable registry":  {func(t *testing.T, f *stateFixture) { seedRegistry(t, f.dbPath, f.owner.AccountID, []byte("damaged")) }, 0},
		"another's planted entry": {plantAnotherRegistry, 9},
	} {
		t.Run(name, func(t *testing.T) {
			f := newStateFixture(t, serverTestOptions{})
			seed.prepare(t, f)
			var expected any
			if page := readRegistry(t, f.handler, "/sync/registry", f.owner.SessionToken); page.Newest != nil {
				expected = page.Newest.EntryHash
			}
			// The owner's phone starts over under a new scope and phrase.
			f.ledger = registrytest.NewLedger(registrytest.NewPhrase(), f.device)
			change := stateChange(f.ledger, f.device, 1, f.ledger.Entries...)

			stored, another := f.checksum(t), strings.Repeat("0", 64)
			f.refuse(t, http.MethodPost, "/sync/state", startOver(change, strings.Repeat("ab", 32), seed.generation, stored, ownerPassword), http.StatusConflict, "registry_conflict")
			f.refuse(t, http.MethodPost, "/sync/state", startOver(change, expected, seed.generation+1, another, ownerPassword), http.StatusConflict, "stale_generation")
			if stored != nil {
				f.refuse(t, http.MethodPost, "/sync/state", startOver(change, expected, seed.generation, another, ownerPassword), http.StatusConflict, "stale_generation")
			}
			f.refuse(t, http.MethodPost, "/sync/state", startOver(change, expected, seed.generation, stored, "wrong"), http.StatusUnauthorized, "invalid_current_password")

			requireStored(t, f, f.post(t, startOver(change, expected, seed.generation, stored, ownerPassword), http.StatusOK), 1)
			requireRecoveryKeyID(t, f, f.ledger.Phrase)
			performJSONRequest(t, f.handler, http.MethodGet, "/sync/recovery-key", nil, f.owner.SessionToken, http.StatusNotFound)
		})
	}
}

// plantAnotherRegistry is what a stolen session can do to an empty account.
func plantAnotherRegistry(t *testing.T, f *stateFixture) {
	thief := registrytest.NewDevice()
	planted := registrytest.NewLedger(registrytest.NewPhrase(), thief)
	f.post(t, stateChange(planted, thief, 9, planted.Entries...), http.StatusOK)
	f.refuse(t, http.MethodPost, "/sync/state", stateChange(f.ledger, f.device, 1, f.ledger.Entries...), http.StatusConflict, "registry_conflict")
}

// The server lost the account's state; the device sends its chain again.
func TestAWholeChainIsSentAgainInOneRequest(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{}).setUp(t)
	for range 2 {
		lost := registrytest.NewDevice()
		f.ledger.AddDevice(f.device, lost)
		f.ledger.Revoke(f.device, lost)
	}
	f.loseSyncState(t)
	requireStored(t, f, f.post(t, stateChange(f.ledger, f.device, 7, f.ledger.Entries...), http.StatusOK), 7)

	// With an earlier phrase change in it, the chain takes the password.
	f.ledger.ChangePhrase(f.device, registrytest.NewPhrase())
	f.ledger.AddDevice(f.device, registrytest.NewDevice())
	f.loseSyncState(t)
	again := stateChange(f.ledger, f.device, 8, f.ledger.Entries...)
	f.refuse(t, http.MethodPost, "/sync/state", again, http.StatusUnauthorized, "invalid_current_password")
	requireStored(t, f, f.post(t, with(again, map[string]any{"current_password": ownerPassword}), http.StatusOK), 8)
	requireRecoveryKeyID(t, f, f.ledger.Phrase)
}

// The server went back to a copy from before a start-over: a self-hosted
// account takes the later chain back whole with its password.
func TestAStartOverCarriesAWholeChain(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{}).setUp(t)
	head := f.ledger.Newest().HashHex()
	lost := registrytest.NewDevice()
	f.ledger = registrytest.NewLedger(registrytest.NewPhrase(), f.device)
	f.ledger.AddDevice(f.device, lost)
	f.ledger.ChangePhrase(f.device, registrytest.NewPhrase())
	f.ledger.Revoke(f.device, lost)
	change := stateChange(f.ledger, f.device, 1, f.ledger.Entries...)

	stored := f.checksum(t)
	f.refuse(t, http.MethodPost, "/sync/state", startOver(change, head, 1, stored, ""), http.StatusUnauthorized, "invalid_current_password")
	f.refuse(t, http.MethodPost, "/sync/state",
		with(startOver(change, head, 1, stored, ownerPassword), map[string]any{"recovery_package": nil}), http.StatusBadRequest, "invalid_state_write")
	requireStored(t, f, f.post(t, startOver(change, head, 1, stored, ownerPassword), http.StatusOK), 1)
	requireRecoveryKeyID(t, f, f.ledger.Phrase)
}

// Only the first part of the chain is left: the rest is appended to it.
func TestTheMissingEndOfAChainIsAppended(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{}).setUp(t)
	kept := f.ledger.Newest().HashHex()
	lost := registrytest.NewDevice()
	f.ledger.AddDevice(f.device, lost)
	f.ledger.Revoke(f.device, lost)
	requireStored(t, f, f.post(t, with(stateChange(f.ledger, f.device, 5, f.ledger.Entries[1:]...), map[string]any{
		"expected_registry_hash": kept, "expected_generation": 1, "expected_checksum_sha256": f.checksum(t),
	}), http.StatusOK), 5)
}

// A phrase change takes the password and the code, and a write that is refused
// for its objects spends no code.
func TestPhraseChangeTakesPasswordAndCode(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{enableTOTP: true, authRateLimitCount: 1000})
	token, secret, nextStep := enrollOwnerOverHTTP(t, handler)
	device := registrytest.NewDevice()
	ledger := registrytest.NewLedger(registrytest.NewPhrase(), device)
	f := &stateFixture{handler: handler, owner: registerPayload{SessionToken: token}, device: device, ledger: ledger}
	f.setUp(t)
	expected := ledger.Newest().HashHex()
	entry := ledger.ChangePhrase(device, registrytest.NewPhrase())
	change := with(stateChange(ledger, device, 2, entry), map[string]any{
		"expected_registry_hash": expected, "expected_generation": 1, "expected_checksum_sha256": f.checksum(t),
	})

	f.refuse(t, http.MethodPost, "/sync/state", change, http.StatusUnauthorized, "invalid_current_password")
	change["current_password"] = totpTestPassword
	f.refuse(t, http.MethodPost, "/sync/state", change, http.StatusUnauthorized, "totp_invalid_code")
	change["code"] = security.GenerateTOTPCode(secret, nextStep)
	f.refuse(t, http.MethodPost, "/sync/state",
		with(change, map[string]any{"deliveries": signedJSON(ledger.Deliver(device, registry.Recovery))}), http.StatusBadRequest, "invalid_delivery")
	f.refuse(t, http.MethodPost, "/sync/state", with(change, map[string]any{"expected_generation": 2}), http.StatusConflict, "stale_generation")
	f.refuse(t, http.MethodPost, "/sync/state",
		with(change, map[string]any{"expected_checksum_sha256": strings.Repeat("0", 64)}), http.StatusConflict, "stale_generation")
	requireStored(t, f, f.post(t, change, http.StatusOK), 2)
	requireRecoveryKeyID(t, f, ledger.Phrase)

	// The code is spent now.
	fresh := registrytest.NewLedger(registrytest.NewPhrase(), device)
	again := startOver(stateChange(fresh, device, 1, fresh.Entries...), ledger.Newest().HashHex(), 2, f.checksum(t), totpTestPassword)
	again["code"] = change["code"]
	f.refuse(t, http.MethodPost, "/sync/state", again, http.StatusUnauthorized, "totp_replayed")
}

func TestStateWriteRefusesABrokenRequest(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{}).setUp(t)
	head := f.ledger.Newest().HashHex()
	stranger, second := registrytest.NewDevice(), registrytest.NewDevice()
	stored := f.checksum(t)
	atHead := map[string]any{"expected_registry_hash": head, "expected_generation": 1, "expected_checksum_sha256": stored}
	null := json.RawMessage("null")

	// An epoch advance with one more device than f.device.
	advance := f.ledger.Append(f.device, func(next *registry.EntryBody) {
		next.Devices = append(next.Devices, second.Listed())
		next.Epoch++
	})
	good := with(stateChange(f.ledger, f.device, 2, advance), atHead)
	deliveries := f.ledger.DeliverAll(f.device)
	elsewhere := registrytest.NewLedger(registrytest.NewPhrase(), f.device)

	oversized := advance
	oversized.Body = bytes.Repeat([]byte{' '}, registry.MaxEntryBytes+1)
	badSignature := advance
	badSignature.Sig = strings.Repeat("0", 128)
	later := upTo(f.ledger, 1).Append(f.device, func(next *registry.EntryBody) { next.MinProtocol = 3; next.Epoch++ })
	laterFormat := bytes.Replace(advance.Body, []byte(`"format":1`), []byte(`"format":2`), 1)

	for _, tc := range []struct {
		name   string
		change map[string]any
		status int
		key    string
	}{
		{"unknown operation", map[string]any{"operation": "replace"}, 400, "invalid_state_write"},
		{"no operation", map[string]any{"operation": nil}, 400, "invalid_state_write"},
		{"no entry", map[string]any{"entries": []any{}}, 400, "invalid_state_write"},
		{"start-over without a first entry", map[string]any{"operation": "start_over", "current_password": ownerPassword}, 400, "invalid_registry_entry"},
		{"start-over with two first entries", map[string]any{"operation": "start_over", "entries": signedJSON(elsewhere.Entries[0], elsewhere.Entries[0]), "current_password": ownerPassword}, 400, "invalid_registry_entry"},
		{"start-over that goes on in another scope", map[string]any{"operation": "start_over", "entries": signedJSON(elsewhere.Entries[0], advance), "current_password": ownerPassword}, 400, "invalid_registry_entry"},
		{"malformed expected hash", map[string]any{"expected_registry_hash": "AB"}, 400, "invalid_state_write"},
		{"no expected generation", map[string]any{"expected_generation": nil}, 400, "invalid_state_write"},
		{"negative expected generation", map[string]any{"expected_generation": -1}, 400, "invalid_state_write"},
		{"blob without the checksum it replaces", map[string]any{"expected_checksum_sha256": nil}, 400, "invalid_state_write"},
		{"null checksum with a generation", map[string]any{"expected_checksum_sha256": null}, 400, "invalid_state_write"},
		{"checksum without a generation", map[string]any{"expected_generation": 0}, 400, "invalid_state_write"},
		{"uppercase expected checksum", map[string]any{"expected_checksum_sha256": strings.Repeat("AB", 32)}, 400, "invalid_state_write"},
		{"short expected checksum", map[string]any{"expected_checksum_sha256": "ab"}, 400, "invalid_state_write"},
		{"empty expected checksum", map[string]any{"expected_checksum_sha256": ""}, 400, "invalid_state_write"},
		{"expected checksum that is no text", map[string]any{"expected_checksum_sha256": 1}, 400, "invalid_json"},
		{"expected checksum without a blob", map[string]any{"blob": nil}, 400, "invalid_state_write"},
		{"null checksum without a blob", map[string]any{"blob": nil, "expected_checksum_sha256": null}, 400, "invalid_state_write"},
		{"new epoch without a blob", map[string]any{"blob": nil, "expected_checksum_sha256": nil}, 400, "invalid_state_write"},
		{"new epoch without a recovery package", map[string]any{"recovery_package": nil}, 400, "invalid_state_write"},
		{"new epoch without one device's delivery", map[string]any{"deliveries": signedJSON(deliveries[0])}, 400, "invalid_state_write"},
		{"unknown member", map[string]any{"force": true}, 400, "invalid_json"},
		{"blob that is no base64", map[string]any{"blob": with(blobJSON(6, 2, nil), map[string]any{"ciphertext_base64": "*"})}, 400, "invalid_ciphertext"},
		{"entry with a bad signature", map[string]any{"entries": signedJSON(badSignature)}, 400, "invalid_registry_entry"},
		{"entry of a later protocol", map[string]any{"entries": signedJSON(later)}, 400, "registry_entry_unsupported"},
		{"entry of a later format with other members", map[string]any{"entries": []any{map[string]any{"body": laterFormat, "proof": []int{1}}}}, 400, "registry_entry_unsupported"},
		{"entry under another letter case", map[string]any{"entries": []any{map[string]any{"Body": advance.Body, "sig": advance.Sig}}}, 400, "invalid_registry_entry"},
		{"entry that is no object", map[string]any{"entries": []any{1}}, 400, "invalid_json"},
		{"oversized entry", map[string]any{"entries": signedJSON(oversized)}, 413, "registry_entry_too_large"},
		{"entry sent twice", map[string]any{"entries": signedJSON(advance, advance)}, 400, "invalid_registry_entry"},
		{"one delivery twice", map[string]any{"deliveries": signedJSON(deliveries[0], deliveries[0])}, 400, "invalid_delivery"},
		{"delivery to a stranger", map[string]any{"deliveries": signedJSON(deliveries[0], f.ledger.Deliver(f.device, stranger.ID))}, 400, "invalid_delivery"},
		{"delivery to the recovery key", map[string]any{"deliveries": signedJSON(deliveries[0], f.ledger.Deliver(f.device, registry.Recovery))}, 400, "invalid_delivery"},
		{"recovery package from a stranger", map[string]any{"recovery_package": signedJSON(f.ledger.Deliver(stranger, registry.Recovery))[0]}, 400, "invalid_recovery_package"},
		{"recovery package for a device", map[string]any{"recovery_package": signedJSON(deliveries[0])[0]}, 400, "invalid_recovery_package"},
		{"blob of an older schema", map[string]any{"blob": blobJSON(5, 2, f.ledger.Envelope(f.device, 2))}, 400, "invalid_blob"},
		{"blob without its checksum", map[string]any{"blob": with(blobJSON(6, 2, f.ledger.Envelope(f.device, 2)), map[string]any{"checksum_sha256": nil})}, 400, "invalid_blob"},
		{"blob counter apart from the generation", map[string]any{"blob": blobJSON(6, 2, f.ledger.Envelope(f.device, 3))}, 400, "invalid_blob"},
		{"blob by a stranger", map[string]any{"blob": blobJSON(6, 2, f.ledger.Envelope(stranger, 2))}, 409, "blob_registry_mismatch"},
		{"blob of another scope", map[string]any{"blob": blobJSON(6, 2, elsewhere.Envelope(f.device, 2))}, 409, "blob_registry_mismatch"},
		{"blob that does not advance", map[string]any{"blob": blobJSON(6, 1, f.ledger.Envelope(f.device, 1))}, 409, "stale_generation"},
		{"an older entry expected", map[string]any{"expected_registry_hash": strings.Repeat("0", 64)}, 409, "registry_conflict"},
		{"another generation expected", map[string]any{"expected_generation": 2}, 409, "stale_generation"},
		{"no backup expected", map[string]any{"expected_generation": 0, "expected_checksum_sha256": null}, 409, "stale_generation"},
		{"another backup expected", map[string]any{"expected_checksum_sha256": strings.Repeat("0", 64)}, 409, "stale_generation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.refuse(t, http.MethodPost, "/sync/state", with(good, tc.change), tc.status, tc.key)
		})
	}

	// A start-over draws a new scope; the stored genesis is none.
	same := &registrytest.Ledger{Phrase: f.ledger.Phrase, Entries: f.ledger.Entries[:1]}
	f.refuse(t, http.MethodPost, "/sync/state",
		startOver(stateChange(same, f.device, 2, same.Entries...), head, 1, stored, ownerPassword), http.StatusBadRequest, "invalid_registry_entry")

	requireStored(t, f, f.post(t, good, http.StatusOK), 2)
}

// The list lengths are judged before an object is built, so also with empty
// objects; a request at both limits passes.
func TestAStateWriteHoldsAWholeChainAndADeliveryPerDevice(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{maxBlobBytes: 1 << 20})
	for len(f.ledger.Entries) < registry.MaxChainEntries-1 {
		// A new label, because an entry has to change something.
		f.ledger.Append(f.ledger.Phrase, func(next *registry.EntryBody) { next.Devices = []registry.Device{f.device.Listed()} })
	}
	devices := []registry.Device{f.device.Listed()}
	for len(devices) < maxStateDeliveries {
		devices = append(devices, registrytest.NewDevice().Listed())
	}
	f.ledger.Append(f.ledger.Phrase, func(next *registry.EntryBody) { next.Devices, next.Epoch = devices, next.Epoch+1 })
	full := stateChange(f.ledger, f.device, 1, f.ledger.Entries...)

	empty := func(count int) []any { return slices.Repeat([]any{map[string]any{}}, count) }
	for name, change := range map[string]map[string]any{
		"an entry too many":    {"entries": empty(registry.MaxChainEntries + 1)},
		"a delivery too many":  {"deliveries": empty(maxStateDeliveries + 1)},
		"a whole chain and on": {"entries": append(signedJSON(f.ledger.Entries...), map[string]any{})},
	} {
		t.Run(name, func(t *testing.T) {
			f.refuse(t, http.MethodPost, "/sync/state", with(full, change), http.StatusBadRequest, "invalid_state_write")
		})
	}
	// At the limits the objects themselves are judged.
	f.refuse(t, http.MethodPost, "/sync/state",
		with(full, map[string]any{"entries": empty(registry.MaxChainEntries)}), http.StatusBadRequest, "invalid_registry_entry")
	f.refuse(t, http.MethodPost, "/sync/state",
		with(full, map[string]any{"deliveries": empty(maxStateDeliveries)}), http.StatusBadRequest, "invalid_delivery")

	page := f.post(t, full, http.StatusOK)
	var written stateWriteResponse
	decodeResponse(t, page.Body.Bytes(), &written)
	if written.Newest.Seq != registry.MaxChainEntries-1 {
		t.Fatalf("newest seq %d after a whole chain", written.Newest.Seq)
	}
}

// What a list past its limit takes must not grow with the list.
func TestObjectsPastTheLimitAreNotBuilt(t *testing.T) {
	const objects = 200_000
	array := []byte("[" + strings.Repeat("{},", objects-1) + "{}]")
	for name, list := range map[string]signedList{
		"entries": newStateWriteRequest().Entries, "deliveries": newStateWriteRequest().Deliveries,
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if err := list.UnmarshalJSON(array); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		runtime.ReadMemStats(&after)
		if !list.tooMany || list.objects != nil {
			t.Fatalf("%s: %d objects built, too many = %t", name, len(list.objects), list.tooMany)
		}
		if took := after.TotalAlloc - before.TotalAlloc; took > objects {
			t.Fatalf("%s: %d empty objects took %d bytes", name, objects, took)
		}
	}
}

// A repeated member would start the count again, in any letter case.
func TestAListSentTwiceIsRefused(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{})
	valid, err := json.Marshal(stateChange(f.ledger, f.device, 1, f.ledger.Entries...))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, repeated := range []string{`"entries":[]`, `"Entries":[{}]`, `"deliveries":[]`, `"DELIVERIES":null`} {
		body := json.RawMessage("{" + repeated + "," + string(valid[1:]))
		response := performJSONRequest(t, f.handler, http.MethodPost, "/sync/state", body, f.owner.SessionToken, http.StatusBadRequest)
		expectErrorKey(t, response.Body.Bytes(), "invalid_state_write")
	}
	performJSONRequest(t, f.handler, http.MethodPost, "/sync/state", json.RawMessage(valid), f.owner.SessionToken, http.StatusOK)
}

// A list that failed to decode has been read all the same: the next one is a
// second list.
func TestAListAfterABrokenOneIsRefused(t *testing.T) {
	list := newStateWriteRequest().Entries
	if err := list.UnmarshalJSON([]byte(`5`)); err == nil || list.tooMany {
		t.Fatalf("a number as a list: error %v, too many = %t", err, list.tooMany)
	}
	if err := list.UnmarshalJSON([]byte(`[{}]`)); err != nil {
		t.Fatalf("second list: %v", err)
	}
	if !list.tooMany || list.objects != nil {
		t.Fatalf("%d objects built, too many = %t", len(list.objects), list.tooMany)
	}
}

func TestArrayIsLonger(t *testing.T) {
	for value, want := range map[string]bool{
		`null`:                     false,
		`[]`:                       false,
		`[ {} , {} ]`:              false,
		`[{},{},{}]`:               true,
		`[1,2,3]`:                  true,
		`[[1,2,3],{"a":1,"b":2}]`:  false,
		`["a,b,c]","\",\",\\"]`:    false,
		`["\\",{"}":"]"},"[{"]`:    true,
		`{"a":1,"b":2,"c":3}`:      false,
		`"[1,2,3]"`:                false,
		`[{"a":[1,2,{"b":[]}]},1]`: false,
	} {
		if !json.Valid([]byte(value)) {
			t.Fatalf("%s is no JSON", value)
		}
		if got := arrayIsLonger([]byte(value), 2); got != want {
			t.Errorf("%s longer than 2 = %t, want %t", value, got, want)
		}
	}
}

// An almost full chain and a full one have error keys of their own, so that a
// client can offer what is left: a removal, and then only a start-over.
func TestAFullChainSaysSo(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{})
	fill := func(signer registrytest.Party, length int) {
		for len(f.ledger.Entries) < length {
			f.ledger.Append(signer, func(next *registry.EntryBody) { next.Devices = []registry.Device{f.device.Listed()} })
		}
	}
	refuse := func(entry registry.Signed, head string, key string) {
		t.Helper()
		f.refuse(t, http.MethodPost, "/sync/state", map[string]any{
			"operation": "append", "entries": signedJSON(entry), "expected_registry_hash": head, "expected_generation": 1,
		}, http.StatusConflict, key)
	}
	fill(f.device, registry.MaxChainEntries-64)
	f.post(t, stateChange(f.ledger, f.device, 1, f.ledger.Entries...), http.StatusOK)
	head := f.ledger.Newest().HashHex()
	almostFull := len(f.ledger.Entries)
	refuse(f.ledger.AddDevice(f.device, registrytest.NewDevice()), head, "registry_last_places")

	f.ledger.Entries = f.ledger.Entries[:almostFull]
	fill(f.ledger.Phrase, registry.MaxChainEntries)
	f.post(t, map[string]any{
		"operation": "append", "entries": signedJSON(f.ledger.Entries[almostFull:]...), "expected_registry_hash": head, "expected_generation": 1,
	}, http.StatusOK)
	head = f.ledger.Newest().HashHex()
	refuse(f.ledger.AddDevice(f.ledger.Phrase, registrytest.NewDevice()), head, "registry_full")

	f.ledger = registrytest.NewLedger(registrytest.NewPhrase(), f.device)
	requireStored(t, f, f.post(t, startOver(stateChange(f.ledger, f.device, 1, f.ledger.Entries...), head, 1, f.checksum(t), ownerPassword), http.StatusOK), 1)
}

func TestTwoStateWritesAtOnceStoreOne(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{}).setUp(t)
	other := loginOwnerSession(t, f.handler)
	expected := f.ledger.Newest().HashHex()
	bodies := make([]map[string]any, 2)
	ledgers := make([]*registrytest.Ledger, 2)
	for i := range bodies {
		branch := *f.ledger
		branch.Entries = append([]registry.Signed{}, f.ledger.Entries...)
		entry := branch.Append(f.device, func(next *registry.EntryBody) { next.Epoch++ })
		ledgers[i] = &branch
		bodies[i] = with(stateChange(&branch, f.device, 2, entry), map[string]any{
			"expected_registry_hash": expected, "expected_generation": 1, "expected_checksum_sha256": f.checksum(t),
		})
	}

	responses := make([]*httptest.ResponseRecorder, 2)
	var group sync.WaitGroup
	for i, token := range []string{f.owner.SessionToken, other} {
		group.Go(func() {
			// The account's two devices share one transfer slot.
			for {
				responses[i] = serveJSON(t, f.handler, http.MethodPost, "/sync/state", bodies[i], token)
				if responses[i].Code != http.StatusServiceUnavailable {
					return
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
	group.Wait()
	winner := 0
	if responses[1].Code == http.StatusOK {
		winner = 1
	}
	if responses[winner].Code != http.StatusOK || responses[1-winner].Code != http.StatusConflict {
		t.Fatalf("answers %d and %d, want one success and one conflict", responses[0].Code, responses[1].Code)
	}
	expectErrorKey(t, responses[1-winner].Body.Bytes(), "registry_conflict")
	f.ledger = ledgers[winner]
	requireStored(t, f, responses[winner], 2)
}

// A managed account whose bridge issues no permissions has no way to start
// over, so a registry that a stolen session stored there would shut its owner
// out: it can store none.
func TestManagedAccountsStoreNoRegistry(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{store: store, authRateLimitCount: 1000})
	const accountID = "managedacct0038"
	session := performJSONRequest(t, handler, http.MethodPost, "/managed/session",
		map[string]string{"account_id": accountID, "authorized_at": authorizedNow()}, "test-managed-bridge-token", http.StatusOK)
	var minted registerPayload
	decodeResponse(t, session.Body.Bytes(), &minted)
	device := registrytest.NewDevice()
	f := &stateFixture{handler: handler, owner: minted, device: device, ledger: registrytest.NewLedger(registrytest.NewPhrase(), device)}
	first := stateChange(f.ledger, device, 1, f.ledger.Entries...)
	f.refuse(t, http.MethodPost, "/sync/state", first, http.StatusForbidden, "managed_account_step_up")
	f.refuse(t, http.MethodPost, "/sync/state", startOver(first, nil, 0, nil, "any"), http.StatusForbidden, "managed_account_step_up")

	// Were one stored, the bridge would not write a protocol 1 package beside it.
	seedRegistry(t, dbPath, minted.AccountID, []byte("stored"))
	body := recoveryKeyBody(strings.Repeat("d", 16), nil)
	body["expect_absent"] = true
	response := performJSONRequest(t, handler, http.MethodPut, "/managed/accounts/"+accountID+"/recovery-key", body, "test-managed-bridge-token", http.StatusConflict)
	expectErrorKey(t, response.Body.Bytes(), "protocol_2_required")
}

// Wrong passwords on a start-over draw on the account's one step-up budget;
// ordinary changes do not.
func TestStartOverPasswordsAreMetered(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{authRateLimitCount: 2, syncRateLimitCount: 1000}).setUp(t)
	head := f.ledger.Newest().HashHex()
	fresh := registrytest.NewLedger(registrytest.NewPhrase(), f.device)
	change := stateChange(fresh, f.device, 1, fresh.Entries...)
	stored := f.checksum(t)
	for range 2 {
		f.post(t, startOver(change, head, 1, stored, "guess"), http.StatusUnauthorized)
	}
	assertRateLimited(t, f.post(t, startOver(change, head, 1, stored, ownerPassword), http.StatusTooManyRequests))

	entry := f.ledger.AddDevice(f.device, registrytest.NewDevice())
	f.post(t, map[string]any{"operation": "append", "entries": signedJSON(entry), "expected_registry_hash": head, "expected_generation": 1}, http.StatusOK)
}

func TestStateWritesHoldTransferSlots(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{blobSlotWait: time.Millisecond, maxBlobBytes: 1 << 20})
	server := f.handler.(*Server)
	payload, err := json.Marshal(stateChange(f.ledger, f.device, 1, f.ledger.Entries...))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	send := func(contentLength int64, body []byte) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/sync/state", bytes.NewReader(body))
		request.ContentLength = contentLength
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+f.owner.SessionToken)
		recorder := httptest.NewRecorder()
		f.handler.ServeHTTP(recorder, request)
		return recorder
	}

	server.blobAccounts.Store(f.owner.AccountID, struct{}{})
	expectBlobTransferBusy(t, send(int64(len(payload)), payload), "2")
	server.blobAccounts.Delete(f.owner.AccountID)

	// A request of unknown or chain size also needs the one chain slot.
	server.chainSlot <- struct{}{}
	expectBlobTransferBusy(t, send(-1, payload), "2")
	expectBlobTransferBusy(t, send(20<<20, payload), "2")
	if len(server.blobSlots) != 0 {
		t.Fatal("a refused state write kept its blob slot")
	}
	tooLarge := bytes.Repeat([]byte{' '}, int(server.maxBlobRequestBytes)+stateObjectsRequestBytes+1)
	if response := send(1, tooLarge); response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body past its declared size = %d", response.Code)
	}
	<-server.chainSlot

	if response := send(-1, payload); response.Code != http.StatusOK {
		t.Fatalf("unknown size with the slot free = %d %s", response.Code, response.Body.String())
	}
	if len(server.chainSlot) != 0 || len(server.blobSlots) != 0 {
		t.Fatal("a finished state write kept a slot")
	}
}

func TestStateWritesAreRateLimitedPerAccount(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 1})
	token := registerOwner(t, handler).SessionToken
	performJSONRequest(t, handler, http.MethodPost, "/sync/state", map[string]any{}, token, http.StatusBadRequest)
	assertRateLimited(t, performJSONRequest(t, handler, http.MethodPost, "/sync/state", map[string]any{}, token, http.StatusTooManyRequests))
	performJSONRequest(t, handler, http.MethodPost, "/sync/state", map[string]any{}, "", http.StatusUnauthorized)
}

// A damaged registry or a failing store is the server's fault, never a
// judgement on the request.
func TestStateFaultsAreInternal(t *testing.T) {
	damaged := newStateFixture(t, serverTestOptions{})
	seedRegistry(t, damaged.dbPath, damaged.owner.AccountID, []byte("damaged"))
	head := strings.Repeat("a", 64)
	atHead := map[string]any{"expected_registry_hash": head}
	damaged.refuse(t, http.MethodPost, "/sync/state",
		with(stateChange(damaged.ledger, damaged.device, 1, damaged.ledger.Entries...), atHead), http.StatusInternalServerError, "internal_error")
	damaged.refuse(t, http.MethodPut, "/sync/blob",
		replacing(blobJSON(6, 1, damaged.ledger.Envelope(damaged.device, 1)), 0, nil), http.StatusInternalServerError, "internal_error")

	broken := newStateFixture(t, serverTestOptions{})
	dropTable(t, broken.dbPath, "device_registry_entries")
	for path, body := range map[string]map[string]any{
		"POST /sync/state":       stateChange(broken.ledger, broken.device, 1, broken.ledger.Entries...),
		"PUT /sync/blob":         with(blobJSON(5, 1, []byte("x")), map[string]any{"expected_generation": 0}),
		"PUT /sync/recovery-key": recoveryKeyBody(strings.Repeat("d", 16), map[string]string{"current_password": ownerPassword}),
	} {
		method, route, _ := strings.Cut(path, " ")
		response := performJSONRequest(t, broken.handler, method, route, body, broken.owner.SessionToken, http.StatusInternalServerError)
		expectErrorKey(t, response.Body.Bytes(), "internal_error")
	}
}

func TestStateWritesAreLoggedByOperation(t *testing.T) {
	var sink bytes.Buffer
	f := newStateFixture(t, serverTestOptions{logger: logging.NewJSONLogger(&sink)})
	logged := func(want map[string]any) {
		t.Helper()
		entry := findAuditEntry(auditEntries(t, sink.String()), "state_write")
		if want["event"] != nil {
			entry = findAuditEntry(auditEntries(t, sink.String()), want["event"].(string))
		}
		for name, value := range want {
			if entry[name] != value {
				t.Fatalf("%s = %v, want %v in %v", name, entry[name], value, entry)
			}
		}
		sink.Reset()
	}
	sink.Reset()
	f.setUp(t)
	logged(map[string]any{"operation": "append", "result": "success", "account_id": f.owner.AccountID})

	head := f.ledger.Newest().HashHex()
	entry := f.ledger.ChangePhrase(f.device, registrytest.NewPhrase())
	stored := f.checksum(t)
	sink.Reset()
	change := with(stateChange(f.ledger, f.device, 2, entry), map[string]any{
		"expected_registry_hash": head, "expected_generation": 1, "expected_checksum_sha256": stored,
	})
	f.post(t, change, http.StatusUnauthorized)
	logged(map[string]any{"event": "step_up_failure", "operation": "phrase_change"})
	f.post(t, with(change, map[string]any{"operation": "secret text"}), http.StatusBadRequest)
	if strings.Contains(sink.String(), "secret text") {
		t.Fatal("request text reached the log")
	}
	logged(map[string]any{"operation": nil, "error_code": "invalid_state_write"})

	fresh := registrytest.NewLedger(registrytest.NewPhrase(), f.device)
	f.post(t, startOver(stateChange(fresh, f.device, 1, fresh.Entries...), head, 1, stored, ownerPassword), http.StatusOK)
	logged(map[string]any{"operation": "start_over", "result": "success"})
}

// A phone signed out by another's sign-in, attach or removal leaves an entry
// that says why, and names neither the phone nor its session.
func TestSessionsEndedOnTheSideAreLogged(t *testing.T) {
	var sink bytes.Buffer
	f := newStateFixture(t, serverTestOptions{
		logger: logging.NewJSONLogger(&sink), logClientIP: true, maxDevices: 1, maxSessions: 2,
	}).setUp(t)
	const first, second, label = "device-first-one", "device-second-one", "Pixel of the owner"
	requireLogged := func(route, reason string, sessions float64) {
		t.Helper()
		raw := sink.String()
		entry := findAuditEntry(auditEntries(t, raw), "sessions_ended")
		if entry == nil || entry["reason"] != reason || entry["route"] != route || entry["sessions"] != sessions ||
			entry["account_id"] != f.owner.AccountID || entry["client_ip"] == nil || len(entry) != 10 {
			t.Fatalf("unexpected entry %v", entry)
		}
		for _, private := range []string{first, second, label, "owner@example.com", f.owner.SessionToken} {
			if strings.Contains(raw, private) {
				t.Fatalf("the log names %q", private)
			}
		}
		sink.Reset()
	}
	attachTestDevice(t, f.handler, f.owner.SessionToken, first, label)
	other := loginOwnerSession(t, f.handler)
	if findAuditEntry(auditEntries(t, sink.String()), "sessions_ended") != nil {
		t.Fatal("logged although nothing ended")
	}
	sink.Reset()
	attachTestDevice(t, f.handler, other, second, label)
	requireLogged("POST /sync/devices", "device_dropped", 1)

	third := loginOwnerSession(t, f.handler)
	sink.Reset()
	fourth := loginOwnerSession(t, f.handler)
	requireLogged("POST /auth/login", "session_cap", 1)

	attachTestDevice(t, f.handler, third, first, label)
	sink.Reset()
	performJSONRequest(t, f.handler, http.MethodDelete, "/sync/devices/"+first, nil, fourth, http.StatusOK)
	requireLogged("DELETE /sync/devices/{device_id}", "device_removed", 1)
}
