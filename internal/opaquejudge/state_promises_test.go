package opaquejudge

import (
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry/registrytest"
)

// The written promises about replacing the recovery package alone and about
// putting an earlier state back, on an account with a registration record.

// stateListed is an account with a registry of one device, and the write that
// made it.
func stateListed(t *testing.T) (*member, *registrytest.Ledger, registrytest.Party, map[string]any) {
	t.Helper()
	m := newRoutes(t, routeOptions{limit: 100}).member(owner)
	ledger, device, first := firstState("append")
	wants(t, m.call(http.MethodPost, "/sync/state", encode(t, first), nil), http.StatusOK, "")
	return m, ledger, device, first
}

func statePackage(t *testing.T, request map[string]any) []byte {
	t.Helper()
	return unStd(t, request["recovery_package"].(map[string]any)["body"].(string))
}

func stateReplacement(ledger *registrytest.Ledger, sender registrytest.Party, stored []byte) map[string]any {
	next := ledger.Deliver(sender, registry.Recovery)
	return map[string]any{
		"operation": "append", "entries": []any{}, "deliveries": []any{}, "recovery_package": signed(next)[0],
		"package_replacement":    map[string]any{"replaces": registry.PackageHashHex(stored), "sig": ledger.Replacement(sender, stored, next.Body)},
		"expected_registry_hash": ledger.Newest().HashHex(), "expected_generation": 1,
	}
}

func stateWith(body, members map[string]any) map[string]any {
	changed := maps.Clone(body)
	maps.Copy(changed, members)
	return changed
}

// stateBesidePackage is everything stored but the recovery package.
func (r *routes) stateBesidePackage() string {
	r.t.Helper()
	var kept strings.Builder
	for line := range strings.Lines(r.stored()) {
		if !strings.HasPrefix(line, "recovery_packages_v2.") {
			kept.WriteString(line)
		}
	}
	return kept.String()
}

func TestStateAPackageReplacementChangesNothingElse(t *testing.T) {
	m, ledger, device, first := stateListed(t)
	m.enrollTOTP()
	attachTablet(m)

	whole, beside := m.stored(), m.stateBesidePackage()
	request := stateReplacement(ledger, device, statePackage(t, first))
	wants(t, m.call(http.MethodPost, "/sync/state", encode(t, request), nil), http.StatusOK, "")

	if m.stored() == whole {
		t.Fatal("the package was not replaced")
	}
	if after := m.stateBesidePackage(); after != beside {
		t.Fatalf("more than the package changed\nbefore: %s\nafter: %s", beside, after)
	}
}

func TestStateARefusedPackageReplacementStoresNothing(t *testing.T) {
	m, ledger, device, first := stateListed(t)
	stored := statePackage(t, first)
	refused := func(name string, request map[string]any, status int, key string) {
		t.Helper()
		before := m.stored()
		answer := m.call(http.MethodPost, "/sync/state", encode(t, request), nil)
		if answer.Code != status || decode(t, answer)["error"] != key {
			t.Errorf("%s: %d %s, want %d %s", name, answer.Code, answer.Body, status, key)
		}
		if m.stored() != before {
			t.Errorf("%s: a refused request changed what is stored", name)
		}
	}

	good := stateReplacement(ledger, device, stored)
	sig := good["package_replacement"].(map[string]any)["sig"]
	entry := (&registrytest.Ledger{Phrase: ledger.Phrase, Entries: ledger.Entries[:1:1]}).AddDevice(device, registrytest.NewDevice())
	for name, change := range map[string]map[string]any{
		"with an entry":             {"entries": signed(entry)},
		"with a delivery":           {"deliveries": signed(ledger.Deliver(device, device.ID))},
		"with a blob":               {"blob": blob(6, ledger.Envelope(device, 2)), "expected_checksum_sha256": first["blob"].(map[string]any)["checksum_sha256"]},
		"as a start-over":           {"operation": "start_over"},
		"without a package":         {"recovery_package": nil},
		"without an expected entry": {"expected_registry_hash": nil},
		"a malformed expected hash": {"expected_registry_hash": "AB"},
		"a malformed replaces":      {"package_replacement": map[string]any{"replaces": "ab", "sig": sig}},
	} {
		refused(name, stateWith(good, change), http.StatusBadRequest, "invalid_state_write")
	}
	stranger := registrytest.NewDevice()
	refused("an unlisted device", stateReplacement(ledger, stranger, stored), http.StatusBadRequest, "invalid_recovery_package")
	posing := stranger
	posing.ID = device.ID
	refused("a key that is not the listed one", stateReplacement(ledger, posing, stored), http.StatusBadRequest, "invalid_recovery_package")
	refused("a signature for another new package",
		stateWith(good, map[string]any{"recovery_package": signed(ledger.Deliver(device, registry.Recovery))[0]}), http.StatusBadRequest, "invalid_recovery_package")
	refused("another package named", stateReplacement(ledger, device, []byte("another")), http.StatusConflict, "recovery_package_conflict")

	wants(t, m.call(http.MethodPost, "/sync/state", encode(t, good), nil), http.StatusOK, "")
	refused("sent again", good, http.StatusConflict, "recovery_package_conflict")
	stored = statePackage(t, good)

	// A later entry ends what was signed before it.
	earlier := stateReplacement(ledger, device, stored)
	head := ledger.Newest().HashHex()
	second := registrytest.NewDevice()
	added := ledger.AddDevice(device, second)
	wants(t, m.call(http.MethodPost, "/sync/state", encode(t, map[string]any{
		"operation": "append", "entries": signed(added), "expected_registry_hash": head, "expected_generation": 1,
	}), nil), http.StatusOK, "")
	refused("signed before an entry", earlier, http.StatusConflict, "registry_conflict")
	refused("that signature after the entry", stateWith(stateReplacement(ledger, device, stored), map[string]any{
		"package_replacement": earlier["package_replacement"],
	}), http.StatusBadRequest, "invalid_recovery_package")
	refused("its package after the entry", stateWith(earlier, map[string]any{"expected_registry_hash": ledger.Newest().HashHex()}),
		http.StatusBadRequest, "invalid_recovery_package")

	head = ledger.Newest().HashHex()
	removal := ledger.Revoke(device, second)
	sealed := ledger.Deliver(device, registry.Recovery)
	next := blob(6, ledger.Envelope(device, 2))
	next["generation"] = 2
	wants(t, m.call(http.MethodPost, "/sync/state", encode(t, map[string]any{
		"operation": "append", "entries": signed(removal), "deliveries": signed(ledger.DeliverAll(device)...),
		"recovery_package": signed(sealed)[0], "blob": next, "expected_registry_hash": head, "expected_generation": 1,
		"expected_checksum_sha256": first["blob"].(map[string]any)["checksum_sha256"],
	}), nil), http.StatusOK, "")
	refused("a removed device", stateWith(stateReplacement(ledger, second, sealed.Body), map[string]any{"expected_generation": 2}),
		http.StatusBadRequest, "invalid_recovery_package")

	current := stateWith(stateReplacement(ledger, device, sealed.Body), map[string]any{"expected_generation": 2})
	session := m.session
	m.session = "no-session"
	refused("without a session", current, http.StatusUnauthorized, "unauthorized")
	m.session = session
	m.exec(`DELETE FROM recovery_packages_v2`)
	refused("none is stored", current, http.StatusConflict, "recovery_package_conflict")
}

// stateHeld is the registry, sealed keys, recovery package and backup of an
// account, without its id and the times.
func (r *routes) stateHeld(accountID string) string {
	r.t.Helper()
	var held strings.Builder
	for _, query := range []string{
		`SELECT seq, epoch, entry_hash, sig, cosig, body FROM device_registry_entries WHERE account_id = ? ORDER BY seq`,
		`SELECT recipient_id, epoch, sig, body FROM epoch_key_deliveries WHERE account_id = ? ORDER BY recipient_id`,
		`SELECT recovery_key_id, epoch, sig, body FROM recovery_packages_v2 WHERE account_id = ?`,
		`SELECT schema_version, generation, checksum_sha256, ciphertext FROM encrypted_blobs WHERE account_id = ?`,
	} {
		rows, err := r.raw.Query(query, accountID)
		must(r.t, err)
		columns, err := rows.Columns()
		must(r.t, err)
		count := 0
		for ; rows.Next(); count++ {
			values, into := make([]any, len(columns)), make([]any, len(columns))
			for i := range values {
				into[i] = &values[i]
			}
			must(r.t, rows.Scan(into...))
			fmt.Fprintln(&held, values...)
		}
		must(r.t, rows.Err())
		must(r.t, rows.Close())
		fmt.Fprintf(&held, "%d rows\n", count)
	}
	return held.String()
}

// stateSent requires every signed object and the backup of request in held.
func stateSent(t *testing.T, held string, request map[string]any) {
	t.Helper()
	objects := append([]map[string]any{request["recovery_package"].(map[string]any)}, request["entries"].([]map[string]any)...)
	objects = append(objects, request["deliveries"].([]map[string]any)...)
	sealed := []string{request["blob"].(map[string]any)["ciphertext_base64"].(string)}
	for _, object := range objects {
		sealed = append(sealed, object["body"].(string))
	}
	for _, text := range sealed {
		raw, err := base64.StdEncoding.DecodeString(text)
		must(t, err)
		if !strings.Contains(held, fmt.Sprintf("%d", raw)) {
			t.Fatal("an object of the request is not stored")
		}
	}
}

func TestStateAnEarlierStateReturnsByTwoStartOvers(t *testing.T) {
	m, ledger, device, first := stateListed(t)
	// The same list, with a package sealed again since.
	wants(t, m.call(http.MethodPost, "/sync/state", encode(t, stateReplacement(ledger, device, statePackage(t, first))), nil), http.StatusOK, "")
	later := m.stateHeld(m.id)

	proven := func(sent []byte) func(*http.Request) {
		return proofOf(m.begun("state-write").header(t, "", sent))
	}
	refused := func(request map[string]any, status int, key string, proof bool) {
		t.Helper()
		before := m.stateHeld(m.id)
		sent := encode(t, request)
		var edit func(*http.Request)
		if proof {
			edit = proven(sent)
		}
		wants(t, m.call(http.MethodPost, "/sync/state", sent, edit), status, key)
		if m.stateHeld(m.id) != before {
			t.Fatal("a refused request changed what is stored")
		}
	}
	startedOver := func(request map[string]any) {
		t.Helper()
		refused(request, http.StatusUnauthorized, "invalid_current_password", false)
		sent := encode(t, request)
		wants(t, m.call(http.MethodPost, "/sync/state", sent, proven(sent)), http.StatusOK, "")
		stateSent(t, m.stateHeld(m.id), request)
	}
	checksum := func(body map[string]any) any { return body["blob"].(map[string]any)["checksum_sha256"] }
	// over is body sent to an account whose newest entry and backup are those.
	over := func(body map[string]any, operation string, newest *registrytest.Ledger, stored map[string]any) map[string]any {
		return stateWith(body, map[string]any{
			"operation": operation, "expected_registry_hash": newest.Newest().HashHex(),
			"expected_generation": 1, "expected_checksum_sha256": checksum(stored),
		})
	}

	// Under the same list the earlier state goes back neither way.
	refused(over(first, "append", ledger, first), http.StatusBadRequest, "invalid_registry_entry", false)
	refused(over(first, "start_over", ledger, first), http.StatusBadRequest, "invalid_registry_entry", true)
	if m.stateHeld(m.id) != later {
		t.Fatal("the state moved")
	}

	other, _, away := firstState("start_over")
	startedOver(over(away, "start_over", ledger, first))
	// Nor as more entries after another list.
	refused(over(first, "append", other, away), http.StatusBadRequest, "invalid_registry_entry", false)
	startedOver(over(first, "start_over", other, away))
	returned := m.stateHeld(m.id)

	// An account that holds nothing takes it as it is, without a proof.
	empty := m.member("second-" + owner)
	wants(t, empty.call(http.MethodPost, "/sync/state", encode(t, first), nil), http.StatusOK, "")
	if held := m.stateHeld(empty.id); held != returned {
		t.Fatalf("the two accounts hold different states\n%s\n%s", held, returned)
	}
	stateSent(t, returned, first)
}
