package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry/registrytest"
)

// upload stores the listed device's next backup.
func (f *stateFixture) upload(t *testing.T, generation int64) {
	t.Helper()
	performJSONRequest(t, f.handler, http.MethodPut, "/sync/blob",
		replacing(blobJSON(6, generation, f.ledger.Envelope(f.device, generation)), generation-1, f.checksum(t)),
		f.owner.SessionToken, http.StatusOK)
}

// A write prepared before the server went back to an older copy names the
// backup it saw. Another device has uploaded since, under the same registry
// entry and the same generation, and that backup stays.
func TestAWritePreparedBeforeARestoreReplacesNoOtherBackup(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{}).setUp(t)
	copyPath := filepath.Join(t.TempDir(), "copy.db")
	f.exec(t, `VACUUM INTO '`+copyPath+`'`)
	f.upload(t, 2)

	head, seen := f.ledger.Newest().HashHex(), f.checksum(t)
	atHead := map[string]any{"expected_registry_hash": head, "expected_generation": 2, "expected_checksum_sha256": seen}
	fresh := registrytest.NewLedger(registrytest.NewPhrase(), f.device)
	advanced := upTo(f.ledger, 1)
	entry := advanced.Append(f.device, func(next *registry.EntryBody) { next.Epoch++ })
	prepared := []struct {
		name, method, path string
		body               map[string]any
	}{
		{"start-over", http.MethodPost, "/sync/state", startOver(stateChange(fresh, f.device, 1, fresh.Entries...), head, 2, seen, ownerPassword)},
		{"epoch change", http.MethodPost, "/sync/state", with(stateChange(advanced, f.device, 3, entry), atHead)},
		{"upload", http.MethodPut, "/sync/blob", replacing(blobJSON(6, 3, f.ledger.Envelope(f.device, 3)), 2, seen)},
	}

	restored, err := db.Open(copyPath)
	if err != nil {
		t.Fatalf("open the copy: %v", err)
	}
	t.Cleanup(func() { _ = restored.Close() })
	f.store, f.dbPath = restored, copyPath
	f.handler = newTestServerWithOptions(t, serverTestOptions{store: restored, authRateLimitCount: 1000})
	f.upload(t, 2)
	if f.checksum(t) == seen {
		t.Fatal("both backups are the same")
	}

	for _, write := range prepared {
		t.Run(write.name, func(t *testing.T) {
			f.refuse(t, write.method, write.path, write.body, http.StatusConflict, "stale_generation")
		})
	}

	// Each goes through once it names what is stored.
	performJSONRequest(t, f.handler, http.MethodPut, "/sync/blob",
		replacing(prepared[2].body, 2, f.checksum(t)), f.owner.SessionToken, http.StatusOK)
}

// A join brings no backup and names none. After another device's upload the
// generation refuses it, as before.
func TestAJoinWithoutABackupNamesNone(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{}).setUp(t)
	head := f.ledger.Newest().HashHex()
	entry := f.ledger.AddDevice(f.device, registrytest.NewDevice())
	join := map[string]any{
		"operation": "append", "entries": signedJSON(entry), "deliveries": signedJSON(f.ledger.DeliverAll(f.device)...),
		"expected_registry_hash": head, "expected_generation": 1,
	}
	before := upTo(f.ledger, 1)
	performJSONRequest(t, f.handler, http.MethodPut, "/sync/blob",
		replacing(blobJSON(6, 2, before.Envelope(f.device, 2)), 1, f.checksum(t)), f.owner.SessionToken, http.StatusOK)

	f.refuse(t, http.MethodPost, "/sync/state", join, http.StatusConflict, "stale_generation")
	join["expected_generation"] = 2
	f.refuse(t, http.MethodPost, "/sync/state", replacing(join, 2, f.checksum(t)), http.StatusBadRequest, "invalid_state_write")
	requireStored(t, f, f.post(t, join, http.StatusOK), 2)
}

func TestPutBlobNamesTheBackupItReplaces(t *testing.T) {
	null := json.RawMessage("null")
	another := strings.Repeat("0", 64)
	type step struct {
		name       string
		generation int64
		// checksum is the member as sent, nil for an absent one.
		checksum any
		status   int
		key      string
	}
	misshapen := func(stored any) []step {
		return []step{
			{"null beside a generation", 1, null, 400, "invalid_blob"},
			{"a value for generation 0", 0, stored, 400, "invalid_blob"},
			{"uppercase", 1, strings.ToUpper(stored.(string)), 400, "invalid_blob"},
			{"too short", 1, "ab", 400, "invalid_blob"},
			{"empty", 1, "", 400, "invalid_blob"},
			{"no text", 1, 1, 400, "invalid_json"},
			{"no backup expected", 0, null, 409, "stale_generation"},
			{"another backup", 1, another, 409, "stale_generation"},
		}
	}

	t.Run("with a registry", func(t *testing.T) {
		f := newStateFixture(t, serverTestOptions{}).setUp(t)
		blob := blobJSON(6, 2, f.ledger.Envelope(f.device, 2))
		for _, tc := range append(misshapen(f.checksum(t)), step{"absent", 1, nil, 400, "invalid_blob"}) {
			t.Run(tc.name, func(t *testing.T) {
				f.refuse(t, http.MethodPut, "/sync/blob",
					with(blob, map[string]any{"expected_generation": tc.generation, "expected_checksum_sha256": tc.checksum}), tc.status, tc.key)
			})
		}
		performJSONRequest(t, f.handler, http.MethodPut, "/sync/blob",
			replacing(blob, 1, f.checksum(t)), f.owner.SessionToken, http.StatusOK)
	})

	t.Run("on protocol 1", func(t *testing.T) {
		f := newStateFixture(t, serverTestOptions{})
		put := func(body map[string]any) {
			t.Helper()
			performJSONRequest(t, f.handler, http.MethodPut, "/sync/blob", body, f.owner.SessionToken, http.StatusOK)
		}
		f.refuse(t, http.MethodPut, "/sync/blob", replacing(blobJSON(5, 1, []byte("one")), 1, another), http.StatusConflict, "stale_generation")
		put(replacing(blobJSON(5, 1, []byte("one")), 0, nil))
		for _, tc := range misshapen(f.checksum(t)) {
			t.Run(tc.name, func(t *testing.T) {
				f.refuse(t, http.MethodPut, "/sync/blob",
					with(blobJSON(5, 2, []byte("two")), map[string]any{"expected_generation": tc.generation, "expected_checksum_sha256": tc.checksum}), tc.status, tc.key)
			})
		}
		put(with(blobJSON(5, 2, []byte("two")), map[string]any{"expected_generation": 1}))
		put(replacing(blobJSON(5, 3, []byte("three")), 2, f.checksum(t)))
	})
}

// Two devices replace the backup they both saw: one of them does.
func TestTwoUploadsOverOneBackupStoreOne(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{}).setUp(t)
	tokens := []string{f.owner.SessionToken, loginOwnerSession(t, f.handler)}
	bodies := make([]map[string]any, len(tokens))
	for i := range bodies {
		// Different generations, so that only the expected pair stops the second.
		generation := int64(2 + i)
		bodies[i] = replacing(blobJSON(6, generation, f.ledger.Envelope(f.device, generation)), 1, f.checksum(t))
	}
	responses := make([]*httptest.ResponseRecorder, len(tokens))
	var group sync.WaitGroup
	for i, token := range tokens {
		group.Go(func() {
			// The account's two devices share one transfer slot.
			for {
				responses[i] = serveJSON(t, f.handler, http.MethodPut, "/sync/blob", bodies[i], token)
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
	expectErrorKey(t, responses[1-winner].Body.Bytes(), "stale_generation")
	if f.checksum(t) != bodies[winner]["checksum_sha256"] {
		t.Fatal("the stored backup is not the winner's")
	}
}
