package api

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry/registrytest"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

const managedStateAccount = "managedacct0038"

type mintAnswer struct {
	SessionToken      string            `json:"session_token"`
	RecoveryKeyID     *string           `json:"recovery_key_id"`
	NewestEntry       *registryHeadView `json:"newest_entry"`
	NamedEntryMissing bool              `json:"named_entry_missing"`
}

// mintManaged mints for accountID with members beside the required fields.
func mintManaged(t *testing.T, handler http.Handler, accountID string, members map[string]any) mintAnswer {
	t.Helper()
	body := with(map[string]any{"account_id": accountID, "authorized_at": authorizedNow()}, members)
	response := performJSONRequest(t, handler, http.MethodPost, "/managed/session", body, bridgeToken, http.StatusOK)
	var answer mintAnswer
	decodeResponse(t, response.Body.Bytes(), &answer)
	return answer
}

func statePermissionPath(accountID string) string {
	return "/managed/accounts/" + accountID + "/state-permission"
}

func permit(t *testing.T, handler http.Handler, accountID, operation string, phrase registrytest.Party) string {
	t.Helper()
	response := performJSONRequest(t, handler, http.MethodPost, statePermissionPath(accountID), map[string]any{
		"operation": operation, "recovery_key_id": registry.RecoveryKeyID(phrase.KEMPK), "authorized_at": authorizedNow(),
	}, bridgeToken, http.StatusOK)
	var answer statePermissionResponse
	decodeResponse(t, response.Body.Bytes(), &answer)
	if left := time.Until(answer.ExpiresAt); answer.Permission == "" || left <= 0 || left > services.StatePermissionTTL {
		t.Fatalf("permission of %d bytes with %s left", len(answer.Permission), left)
	}
	return answer.Permission
}

// newManagedStateFixture is newStateFixture for a managed account whose bridge
// issues state permissions.
func newManagedStateFixture(t *testing.T, options serverTestOptions) *stateFixture {
	t.Helper()
	f := newStateFixture(t, options)
	f.owner = registerPayload{
		AccountID:    managedStateAccount,
		SessionToken: mintManaged(t, f.handler, managedStateAccount, map[string]any{"state_permissions": true}).SessionToken,
	}
	return f
}

// named mints again with ledger's newest entry as the one the bridge remembers
// and works on with the new session.
func (f *stateFixture) named(t *testing.T, newest registry.Entry) mintAnswer {
	t.Helper()
	answer := mintManaged(t, f.handler, managedStateAccount, map[string]any{
		"state_permissions": true, "expected_newest_entry": map[string]any{"seq": newest.Seq, "entry_hash": newest.HashHex()},
	})
	f.owner.SessionToken = answer.SessionToken
	return answer
}

func TestAMintReportsTheStoredRegistry(t *testing.T) {
	f := newManagedStateFixture(t, serverTestOptions{})
	empty := mintManaged(t, f.handler, managedStateAccount, map[string]any{"state_permissions": true})
	if empty.RecoveryKeyID != nil || empty.NewestEntry != nil || empty.NamedEntryMissing {
		t.Fatalf("an empty account answers %+v", empty)
	}
	f.setUp(t)
	answer := f.named(t, f.ledger.Newest())
	newest := registryHeadView{Seq: 0, EntryHash: f.ledger.Newest().HashHex()}
	if answer.NewestEntry == nil || *answer.NewestEntry != newest || answer.NamedEntryMissing ||
		answer.RecoveryKeyID == nil || *answer.RecoveryKeyID != registry.RecoveryKeyID(f.ledger.Phrase.KEMPK) {
		t.Fatalf("a mint naming the stored entry answers %+v", answer)
	}

	// A sign-in to a self-hosted account says nothing of it.
	login := performJSONRequest(t, f.handler, http.MethodPost, "/auth/login",
		map[string]string{"login": "owner@example.com", "password": ownerPassword}, "", http.StatusOK)
	if strings.Contains(login.Body.String(), "newest_entry") {
		t.Fatalf("a login answers %s", login.Body.String())
	}
}

// An older ovumcy-managed sends neither new field: its accounts stay on
// protocol 1. Without a registry the latest mint decides.
func TestProtocolTwoOpensWithTheBridgesPermissions(t *testing.T) {
	handler := newTestServer(t)
	protocols := func(token string) []int {
		var document struct {
			ProtocolVersions []int `json:"protocol_versions"`
		}
		decodeResponse(t, performJSONRequest(t, handler, http.MethodGet, "/sync/capabilities", nil, token, http.StatusOK).Body.Bytes(), &document)
		return document.ProtocolVersions
	}
	for _, step := range []struct {
		members map[string]any
		want    []int
	}{
		{nil, []int{1}},
		{map[string]any{"state_permissions": false}, []int{1}},
		{map[string]any{"state_permissions": true}, []int{1, 2}},
		{nil, []int{1}},
	} {
		if got := protocols(mintManaged(t, handler, managedStateAccount, step.members).SessionToken); !slices.Equal(got, step.want) {
			t.Fatalf("after a mint with %v: protocols %v, want %v", step.members, got, step.want)
		}
	}
}

// A managed service that went back to a build without permissions must not cut
// off the uploads of an account that has a registry, a lost one included.
func TestAMintWithoutPermissionsKeepsARegistryOpen(t *testing.T) {
	f := newManagedStateFixture(t, serverTestOptions{}).setUp(t)
	f.owner.SessionToken = mintManaged(t, f.handler, managedStateAccount, nil).SessionToken
	performJSONRequest(t, f.handler, http.MethodPut, "/sync/blob",
		with(blobJSON(6, 2, f.ledger.Envelope(f.device, 2)), map[string]any{"expected_generation": 1}), f.owner.SessionToken, http.StatusOK)
	head := f.ledger.Newest().HashHex()
	entry := f.ledger.AddDevice(f.device, registrytest.NewDevice())
	f.post(t, map[string]any{"operation": "append", "entries": signedJSON(entry), "expected_registry_hash": head, "expected_generation": 2}, http.StatusOK)

	f.loseSyncState(t)
	f.named(t, f.ledger.Newest())
	f.owner.SessionToken = mintManaged(t, f.handler, managedStateAccount, nil).SessionToken
	requireStored(t, f, f.post(t, stateChange(f.ledger, f.device, 1, f.ledger.Entries...), http.StatusOK), 1)
}

// A database restored to before a start-over holds the replaced chain and no
// record of its replacement: the entry the bridge remembers is missing, which
// is the safe side, and another permitted start-over ends the wait.
func TestADatabaseFromBeforeAStartOverMissesTheNewEntry(t *testing.T) {
	f := newManagedStateFixture(t, serverTestOptions{}).setUp(t)
	restarted := registrytest.NewLedger(registrytest.NewPhrase(), f.device)
	if !f.named(t, restarted.Newest()).NamedEntryMissing {
		t.Fatal("an entry of the later scope is not missed")
	}
	head := f.ledger.Newest().HashHex()
	entry := f.ledger.AddDevice(f.device, registrytest.NewDevice())
	f.refuse(t, http.MethodPost, "/sync/state", map[string]any{
		"operation": "append", "entries": signedJSON(entry), "expected_registry_hash": head, "expected_generation": 1,
	}, http.StatusConflict, "named_entry_missing")

	f.ledger = restarted
	again := startOver(stateChange(restarted, f.device, 1, restarted.Entries...), head, 1, "")
	again["permission"] = permit(t, f.handler, managedStateAccount, "start_over", restarted.Phrase)
	requireStored(t, f, f.post(t, again, http.StatusOK), 1)
	if f.named(t, restarted.Newest()).NamedEntryMissing {
		t.Fatal("the entry that came back is still missing")
	}
}

func TestAMintRefusesAnImpossibleExpectedEntry(t *testing.T) {
	handler := newTestServer(t)
	hash := strings.Repeat("a", 64)
	for name, tc := range map[string]struct {
		entry       any
		permissions bool
		key         string
	}{
		"without permissions":  {map[string]any{"seq": 0, "entry_hash": hash}, false, "invalid_expected_entry"},
		"negative seq":         {map[string]any{"seq": -1, "entry_hash": hash}, true, "invalid_expected_entry"},
		"seq past the longest": {map[string]any{"seq": registry.MaxChainEntries, "entry_hash": hash}, true, "invalid_expected_entry"},
		"no seq":               {map[string]any{"entry_hash": hash}, true, "invalid_expected_entry"},
		"no hash":              {map[string]any{"seq": 0}, true, "invalid_expected_entry"},
		"uppercase hash":       {map[string]any{"seq": 0, "entry_hash": strings.ToUpper(hash)}, true, "invalid_expected_entry"},
		"unknown member":       {map[string]any{"seq": 0, "entry_hash": hash, "x": 1}, true, "invalid_json"},
		"folded member":        {map[string]any{"Seq": 0, "entry_hash": hash}, true, "invalid_json"},
		"a string":             {hash, true, "invalid_json"},
		"seq as text":          {map[string]any{"seq": "0", "entry_hash": hash}, true, "invalid_json"},
	} {
		t.Run(name, func(t *testing.T) {
			response := performJSONRequest(t, handler, http.MethodPost, "/managed/session", map[string]any{
				"account_id": managedStateAccount, "authorized_at": authorizedNow(),
				"state_permissions": tc.permissions, "expected_newest_entry": tc.entry,
			}, bridgeToken, http.StatusBadRequest)
			expectErrorKey(t, response.Body.Bytes(), tc.key)
		})
	}
}

// A managed account changes its phrase and starts over with a permission for
// exactly that, and does everything else with its session alone.
func TestAManagedAccountSpendsPermissions(t *testing.T) {
	f := newManagedStateFixture(t, serverTestOptions{}).setUp(t)
	head := f.ledger.Newest().HashHex()
	entry := f.ledger.AddDevice(f.device, registrytest.NewDevice())
	f.post(t, map[string]any{"operation": "append", "entries": signedJSON(entry), "expected_registry_hash": head, "expected_generation": 1}, http.StatusOK)

	head = f.ledger.Newest().HashHex()
	phrase := registrytest.NewPhrase()
	entry = f.ledger.ChangePhrase(f.device, phrase)
	change := with(stateChange(f.ledger, f.device, 2, entry), map[string]any{"expected_registry_hash": head, "expected_generation": 1})
	f.refuse(t, http.MethodPost, "/sync/state", change, http.StatusForbidden, "state_permission_required")
	change["permission"] = permit(t, f.handler, managedStateAccount, "phrase_change", phrase)
	requireStored(t, f, f.post(t, change, http.StatusOK), 2)

	before := f.ledger
	head = f.ledger.Newest().HashHex()
	f.ledger = registrytest.NewLedger(registrytest.NewPhrase(), f.device)
	restart := startOver(stateChange(f.ledger, f.device, 1, f.ledger.Entries...), head, 2, "")
	restart["permission"] = permit(t, f.handler, managedStateAccount, "start_over", f.ledger.Phrase)
	requireStored(t, f, f.post(t, restart, http.StatusOK), 1)

	// The bridge still names an entry that the start-over replaced, the newest
	// or an older one, and the account goes on.
	for length := range before.Entries {
		named := (&registrytest.Ledger{Entries: before.Entries[:length+1]}).Newest()
		replaced := f.named(t, named)
		if replaced.NamedEntryMissing || replaced.NewestEntry == nil || replaced.NewestEntry.EntryHash != f.ledger.Newest().HashHex() {
			t.Fatalf("a mint naming replaced entry %d answers %+v", named.Seq, replaced)
		}
	}
	head = f.ledger.Newest().HashHex()
	entry = f.ledger.AddDevice(f.device, registrytest.NewDevice())
	f.post(t, map[string]any{"operation": "append", "entries": signedJSON(entry), "expected_registry_hash": head, "expected_generation": 1}, http.StatusOK)
}

func TestAPermissionCoversOneChangeOnly(t *testing.T) {
	const other = "managedacct0039"
	for name, grant := range map[string]func(t *testing.T, f *stateFixture, phrase registrytest.Party) string{
		"none":    func(*testing.T, *stateFixture, registrytest.Party) string { return "" },
		"made up": func(*testing.T, *stateFixture, registrytest.Party) string { return strings.Repeat("A", 43) },
		"operation": func(t *testing.T, f *stateFixture, phrase registrytest.Party) string {
			return permit(t, f.handler, managedStateAccount, "phrase_change", phrase)
		},
		"key": func(t *testing.T, f *stateFixture, _ registrytest.Party) string {
			return permit(t, f.handler, managedStateAccount, "start_over", registrytest.NewPhrase())
		},
		"account": func(t *testing.T, f *stateFixture, phrase registrytest.Party) string {
			mintManaged(t, f.handler, other, nil)
			permit(t, f.handler, managedStateAccount, "start_over", phrase)
			return permit(t, f.handler, other, "start_over", phrase)
		},
		"expired": func(t *testing.T, f *stateFixture, phrase registrytest.Party) string {
			token := permit(t, f.handler, managedStateAccount, "start_over", phrase)
			t.Cleanup(f.store.SetClockForTests(func() time.Time { return time.Now().Add(services.StatePermissionTTL + time.Second) }))
			return token
		},
		"replaced by a later one": func(t *testing.T, f *stateFixture, phrase registrytest.Party) string {
			token := permit(t, f.handler, managedStateAccount, "start_over", phrase)
			permit(t, f.handler, managedStateAccount, "start_over", phrase)
			return token
		},
		"withdrawn by a session revoke": func(t *testing.T, f *stateFixture, phrase registrytest.Party) string {
			token := permit(t, f.handler, managedStateAccount, "start_over", phrase)
			revokeManagedAsOf(t, f.handler, managedStateAccount, time.Now().UTC().Add(-time.Second))
			f.owner.SessionToken = mintManaged(t, f.handler, managedStateAccount, nil).SessionToken
			return token
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newManagedStateFixture(t, serverTestOptions{}).setUp(t)
			fresh := registrytest.NewLedger(registrytest.NewPhrase(), f.device)
			restart := startOver(stateChange(fresh, f.device, 1, fresh.Entries...), f.ledger.Newest().HashHex(), 1, "")
			restart["permission"] = grant(t, f, fresh.Phrase)
			f.refuse(t, http.MethodPost, "/sync/state", restart, http.StatusForbidden, "state_permission_required")
		})
	}
}

func TestARefusedWriteKeepsThePermissionAndAUsedOneIsGone(t *testing.T) {
	f := newManagedStateFixture(t, serverTestOptions{}).setUp(t)
	head := f.ledger.Newest().HashHex()
	f.ledger = registrytest.NewLedger(registrytest.NewPhrase(), f.device)
	token := permit(t, f.handler, managedStateAccount, "start_over", f.ledger.Phrase)
	restart := startOver(stateChange(f.ledger, f.device, 1, f.ledger.Entries...), head, 1, "")
	restart["permission"] = token

	f.refuse(t, http.MethodPost, "/sync/state", with(restart, map[string]any{"expected_generation": 7}), http.StatusConflict, "stale_generation")
	f.refuse(t, http.MethodPost, "/sync/state", with(restart, map[string]any{"deliveries": nil}), http.StatusBadRequest, "invalid_state_write")
	f.exec(t, `CREATE TRIGGER fault BEFORE INSERT ON encrypted_blobs BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	f.refuse(t, http.MethodPost, "/sync/state", restart, http.StatusInternalServerError, "internal_error")
	f.exec(t, `DROP TRIGGER fault`)
	f.post(t, restart, http.StatusOK)

	again := registrytest.NewLedger(f.ledger.Phrase, f.device)
	repeat := startOver(stateChange(again, f.device, 1, again.Entries...), f.ledger.Newest().HashHex(), 1, "")
	repeat["permission"] = token
	f.refuse(t, http.MethodPost, "/sync/state", repeat, http.StatusForbidden, "state_permission_required")
}

// The server lost entries that the bridge remembers. A removed phone cannot use
// the older chain; a phone that has the whole chain puts it back, an earlier
// phrase change included, without a permission.
func TestALostChainComesBackWholeOrNotAtAll(t *testing.T) {
	for _, tc := range []struct {
		name string
		lose func(t *testing.T, f *stateFixture)
		kept int
		// generation is the stored blob's.
		generation int64
	}{
		{"an older copy", func(t *testing.T, f *stateFixture) { f.exec(t, `DELETE FROM device_registry_entries WHERE seq > 1`) }, 2, 1},
		{"an empty database", func(t *testing.T, f *stateFixture) { f.loseSyncState(t) }, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagedStateFixture(t, serverTestOptions{})
			removed := registrytest.NewDevice()
			f.ledger.AddDevice(f.device, removed)
			f.setUp(t)
			fork := &registrytest.Ledger{Phrase: f.ledger.Phrase, Entries: slices.Clone(f.ledger.Entries)}
			tc.lose(t, f)
			f.ledger.Revoke(f.device, removed)
			f.ledger.ChangePhrase(f.device, registrytest.NewPhrase())

			if answer := f.named(t, f.ledger.Newest()); !answer.NamedEntryMissing {
				t.Fatalf("a mint naming a lost entry answers %+v", answer)
			}
			var head any
			if tc.kept > 0 {
				head = fork.Newest().HashHex()
			}
			at := func(change map[string]any) map[string]any {
				change["expected_registry_hash"], change["expected_generation"] = head, tc.generation
				return change
			}
			next := tc.generation + 1

			shorter := &registrytest.Ledger{Phrase: f.ledger.Phrase, Entries: f.ledger.Entries[:3]}
			f.refuse(t, http.MethodPost, "/sync/state", at(stateChange(shorter, f.device, next, shorter.Entries[tc.kept:]...)), http.StatusConflict, "named_entry_missing")
			fork.Revoke(removed, f.device)
			f.refuse(t, http.MethodPost, "/sync/state", at(stateChange(fork, removed, next, fork.Entries[tc.kept:]...)), http.StatusConflict, "named_entry_missing")
			f.refuse(t, http.MethodPut, "/sync/blob",
				with(blobJSON(6, next, shorter.Envelope(f.device, next)), map[string]any{"expected_generation": tc.generation}), http.StatusConflict, "named_entry_missing")
			f.refuse(t, http.MethodPut, "/sync/blob",
				with(blobJSON(5, next, []byte("protocol 1")), map[string]any{"expected_generation": tc.generation}), http.StatusConflict, "protocol_2_required")
			f.refuse(t, http.MethodPut, "/sync/recovery-key", recoveryKeyBody(strings.Repeat("d", 16), nil), http.StatusConflict, "protocol_2_required")

			// A phrase change past the remembered entry is a new one.
			longer := &registrytest.Ledger{Phrase: f.ledger.Phrase, Entries: slices.Clone(f.ledger.Entries)}
			longer.ChangePhrase(f.device, registrytest.NewPhrase())
			f.refuse(t, http.MethodPost, "/sync/state", at(stateChange(longer, f.device, next, longer.Entries[tc.kept:]...)), http.StatusForbidden, "state_permission_required")

			requireStored(t, f, f.post(t, at(stateChange(f.ledger, f.device, next, f.ledger.Entries[tc.kept:]...)), http.StatusOK), next)
			if answer := f.named(t, f.ledger.Newest()); answer.NamedEntryMissing {
				t.Fatal("the entry that came back is still missing")
			}
			performJSONRequest(t, f.handler, http.MethodPut, "/sync/blob",
				with(blobJSON(6, next+1, f.ledger.Envelope(f.device, next+1)), map[string]any{"expected_generation": next}), f.owner.SessionToken, http.StatusOK)
		})
	}
}

// Nobody has the lost entry any more: a permitted start-over ends the wait.
func TestAPermittedStartOverEndsTheWaitForALostEntry(t *testing.T) {
	f := newManagedStateFixture(t, serverTestOptions{}).setUp(t)
	f.loseSyncState(t)
	lost := f.ledger.Newest()
	if !f.named(t, lost).NamedEntryMissing {
		t.Fatal("the lost entry is not missed")
	}
	f.ledger = registrytest.NewLedger(registrytest.NewPhrase(), f.device)
	restart := startOver(stateChange(f.ledger, f.device, 1, f.ledger.Entries...), nil, 0, "")
	f.refuse(t, http.MethodPost, "/sync/state", restart, http.StatusForbidden, "state_permission_required")
	restart["permission"] = permit(t, f.handler, managedStateAccount, "start_over", f.ledger.Phrase)
	requireStored(t, f, f.post(t, restart, http.StatusOK), 1)
	if f.named(t, lost).NamedEntryMissing {
		t.Fatal("the replaced entry is missed again")
	}
}

func TestStatePermissionRefusals(t *testing.T) {
	handler := newTestServer(t)
	owner := registerOwner(t, handler)
	mintManaged(t, handler, managedStateAccount, nil)
	const lapsed = "managedacct0040"
	mintManaged(t, handler, lapsed, nil)
	performJSONRequest(t, handler, http.MethodPost, "/managed/accounts/"+lapsed+"/premium",
		map[string]any{"active": false, "as_of": authorizedNow()}, bridgeToken, http.StatusOK)
	const revoked = "managedacct0041"
	mintManaged(t, handler, revoked, nil)
	revokeManagedAsOf(t, handler, revoked, time.Now().UTC().Add(time.Minute))

	good := map[string]any{"operation": "start_over", "recovery_key_id": strings.Repeat("a", 32), "authorized_at": authorizedNow()}
	at := func(offset time.Duration) string { return time.Now().UTC().Add(offset).Format(time.RFC3339Nano) }
	for name, tc := range map[string]struct {
		account string
		change  map[string]any
		status  int
		key     string
	}{
		"bad account":        {"bad!", nil, http.StatusBadRequest, "invalid_managed_account"},
		"unknown account":    {"managedacct9999", nil, http.StatusNotFound, "managed_account_not_found"},
		"self-hosted":        {owner.AccountID, nil, http.StatusNotFound, "managed_account_not_found"},
		"lapsed":             {lapsed, nil, http.StatusConflict, "managed_account_lapsed"},
		"revoked since":      {revoked, nil, http.StatusConflict, "managed_authorization_revoked"},
		"unknown operation":  {managedStateAccount, map[string]any{"operation": "append"}, http.StatusBadRequest, "invalid_state_permission"},
		"no operation":       {managedStateAccount, map[string]any{"operation": nil}, http.StatusBadRequest, "invalid_state_permission"},
		"short key id":       {managedStateAccount, map[string]any{"recovery_key_id": "aa"}, http.StatusBadRequest, "invalid_state_permission"},
		"uppercase key id":   {managedStateAccount, map[string]any{"recovery_key_id": strings.Repeat("A", 32)}, http.StatusBadRequest, "invalid_state_permission"},
		"no authorized_at":   {managedStateAccount, map[string]any{"authorized_at": nil}, http.StatusBadRequest, "invalid_managed_instant"},
		"old authorization":  {managedStateAccount, map[string]any{"authorized_at": at(-services.StatePermissionTTL - time.Minute)}, http.StatusBadRequest, "invalid_managed_instant"},
		"from the future":    {managedStateAccount, map[string]any{"authorized_at": at(time.Hour)}, http.StatusBadRequest, "invalid_managed_instant"},
		"an unknown member":  {managedStateAccount, map[string]any{"extra": 1}, http.StatusBadRequest, "invalid_json"},
		"a case-folded name": {managedStateAccount, map[string]any{"Operation": "start_over"}, http.StatusBadRequest, "invalid_json"},
	} {
		t.Run(name, func(t *testing.T) {
			response := performJSONRequest(t, handler, http.MethodPost, statePermissionPath(tc.account), with(good, tc.change), bridgeToken, tc.status)
			expectErrorKey(t, response.Body.Bytes(), tc.key)
		})
	}
	performJSONRequest(t, handler, http.MethodPost, statePermissionPath(managedStateAccount), good, "wrong-token", http.StatusUnauthorized)
	performJSONRequest(t, newTestServerWithOptions(t, serverTestOptions{disableManaged: true}),
		http.MethodPost, statePermissionPath(managedStateAccount), good, bridgeToken, http.StatusServiceUnavailable)
}

func TestNoStatePermissionReachesTheLogOrTheDatabase(t *testing.T) {
	var sink bytes.Buffer
	f := newManagedStateFixture(t, serverTestOptions{logger: logging.NewJSONLogger(&sink)}).setUp(t)
	fresh := registrytest.NewLedger(registrytest.NewPhrase(), f.device)
	token := permit(t, f.handler, managedStateAccount, "start_over", fresh.Phrase)
	restart := startOver(stateChange(fresh, f.device, 1, fresh.Entries...), f.ledger.Newest().HashHex(), 9, "")
	restart["permission"] = token
	f.post(t, restart, http.StatusConflict)

	entry := findAuditEntry(auditEntries(t, sink.String()), "managed_state_permission")
	if entry == nil || entry["result"] != "success" || entry["account_id"] != managedStateAccount {
		t.Fatalf("unexpected entry %v", entry)
	}
	if strings.Contains(sink.String(), token) {
		t.Fatal("the permission reached the log")
	}
	var stored string
	raw := openRawReadConnection(t, f.dbPath)
	if err := raw.QueryRow(`SELECT token_hash || operation || recovery_key_id FROM managed_state_permissions`).Scan(&stored); err != nil {
		t.Fatalf("read the stored permission: %v", err)
	}
	if strings.Contains(stored, token) {
		t.Fatal("the permission is stored in the clear")
	}
}

func TestStatePermissionStoreFaultsAreInternal(t *testing.T) {
	f := newManagedStateFixture(t, serverTestOptions{})
	dropTable(t, f.dbPath, "managed_state_permissions")
	response := performJSONRequest(t, f.handler, http.MethodPost, statePermissionPath(managedStateAccount), map[string]any{
		"operation": "start_over", "recovery_key_id": strings.Repeat("a", 32), "authorized_at": authorizedNow(),
	}, bridgeToken, http.StatusInternalServerError)
	expectErrorKey(t, response.Body.Bytes(), "internal_error")
}
