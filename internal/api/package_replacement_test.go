package api

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry/registrytest"
)

// storedPackage is the body of the stored recovery package.
func (f *stateFixture) storedPackage(t *testing.T) []byte {
	t.Helper()
	var stored struct {
		Package struct {
			Body string `json:"body"`
		} `json:"package"`
	}
	decodeResponse(t, performJSONRequest(t, f.handler, http.MethodGet, "/sync/recovery-package", nil, f.owner.SessionToken, http.StatusOK).Body.Bytes(), &stored)
	body, err := base64.StdEncoding.DecodeString(stored.Package.Body)
	if err != nil || len(body) == 0 {
		t.Fatalf("stored recovery package %q: %v", stored.Package.Body, err)
	}
	return body
}

// replacePackage is the request with which sender replaces stored by a package
// it seals anew, at generation 1.
func (f *stateFixture) replacePackage(sender registrytest.Party, stored []byte) map[string]any {
	next := f.ledger.Deliver(sender, registry.Recovery)
	return map[string]any{
		"operation": "append", "entries": []any{}, "deliveries": []any{},
		"recovery_package": signedJSON(next)[0],
		"package_replacement": map[string]any{
			"replaces": registry.PackageHashHex(stored), "sig": f.ledger.Replacement(sender, stored, next.Body),
		},
		"expected_registry_hash": f.ledger.Newest().HashHex(), "expected_generation": 1,
	}
}

func (f *stateFixture) withSecondDevice(t *testing.T) registrytest.Party {
	t.Helper()
	second := registrytest.NewDevice()
	f.ledger.AddDevice(f.device, second)
	f.setUp(t)
	return second
}

func bodyOf(t *testing.T, request map[string]any) []byte {
	t.Helper()
	body, err := base64.StdEncoding.DecodeString(request["recovery_package"].(map[string]any)["body"].(string))
	if err != nil {
		t.Fatalf("package in the request: %v", err)
	}
	return body
}

// Every listed device can seal the package again. Nothing but the package
// changes, and an answer that got lost is found out by reading.
func TestADeviceReplacesTheRecoveryPackageAlone(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{})
	second := f.withSecondDevice(t)
	for _, sender := range []registrytest.Party{second, f.device, f.device} {
		request := f.replacePackage(sender, f.storedPackage(t))
		requireStored(t, f, f.post(t, request, http.StatusOK), 1)
		if !bytes.Equal(f.storedPackage(t), bodyOf(t, request)) {
			t.Fatal("another recovery package is stored")
		}
		requireRecoveryKeyID(t, f, f.ledger.Phrase)
		f.refuse(t, http.MethodPost, "/sync/state", request, http.StatusConflict, "recovery_package_conflict")
	}
	requireStored(t, f, f.post(t, with(f.replacePackage(second, f.storedPackage(t)), map[string]any{"entries": nil, "deliveries": nil}), http.StatusOK), 1)
}

// What a session without a device key can send is what it saw: packages, and
// at best an earlier request.
func TestAStolenSessionCannotPutAnEarlierPackageBack(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{})
	second := f.withSecondDevice(t)
	first := f.storedPackage(t)
	earlier := f.replacePackage(f.device, first)
	f.post(t, earlier, http.StatusOK)
	latest := f.replacePackage(second, bodyOf(t, earlier))
	f.post(t, latest, http.StatusOK)
	stored := registry.PackageHashHex(bodyOf(t, latest))
	sigOf := func(request map[string]any) any { return request["package_replacement"].(map[string]any)["sig"] }

	f.refuse(t, http.MethodPost, "/sync/state", earlier, http.StatusConflict, "recovery_package_conflict")
	f.refuse(t, http.MethodPost, "/sync/state", with(earlier, map[string]any{"package_replacement": nil}), http.StatusBadRequest, "invalid_state_write")
	thief := registrytest.NewDevice()
	posing := thief
	posing.ID = f.device.ID
	for name, sig := range map[string]any{
		"the earlier signature":     sigOf(earlier),
		"the latest signature":      sigOf(latest),
		"the package's own":         earlier["recovery_package"].(map[string]any)["sig"],
		"a key that is not listed":  f.ledger.Replacement(thief, bodyOf(t, latest), bodyOf(t, earlier)),
		"another device than named": f.ledger.Replacement(second, bodyOf(t, latest), bodyOf(t, earlier)),
		"no signature":              "",
		"uppercase hex":             strings.ToUpper(f.ledger.Replacement(f.device, bodyOf(t, latest), bodyOf(t, earlier))),
	} {
		t.Run(name, func(t *testing.T) {
			f.refuse(t, http.MethodPost, "/sync/state",
				with(earlier, map[string]any{"package_replacement": map[string]any{"replaces": stored, "sig": sig}}), http.StatusBadRequest, "invalid_recovery_package")
		})
	}
	for _, sender := range []registrytest.Party{thief, posing} {
		f.refuse(t, http.MethodPost, "/sync/state", f.replacePackage(sender, bodyOf(t, latest)), http.StatusBadRequest, "invalid_recovery_package")
	}

	// Every later entry ends what was signed before it.
	prepared := f.replacePackage(second, bodyOf(t, latest))
	head := f.ledger.Newest().HashHex()
	removal := f.ledger.Revoke(f.device, second)
	f.post(t, with(stateChange(f.ledger, f.device, 2, removal), map[string]any{
		"expected_registry_hash": head, "expected_generation": 1, "expected_checksum_sha256": f.checksum(t),
	}), http.StatusOK)
	f.refuse(t, http.MethodPost, "/sync/state", prepared, http.StatusConflict, "registry_conflict")
	f.refuse(t, http.MethodPost, "/sync/state",
		with(f.replacePackage(second, f.storedPackage(t)), map[string]any{"expected_generation": 2}), http.StatusBadRequest, "invalid_recovery_package")
}

func TestAPackageReplacementHasOneForm(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{}).setUp(t)
	good := f.replacePackage(f.device, f.storedPackage(t))
	head := f.ledger.Newest().HashHex()
	replacement := good["package_replacement"].(map[string]any)
	delivery := signedJSON(f.ledger.Deliver(f.device, f.device.ID))
	entry := (&registrytest.Ledger{Phrase: f.ledger.Phrase, Entries: slices.Clone(f.ledger.Entries)}).AddDevice(f.device, registrytest.NewDevice())

	for _, tc := range []struct {
		name   string
		change map[string]any
		status int
		key    string
	}{
		{"without a package", map[string]any{"recovery_package": nil}, 400, "invalid_state_write"},
		{"with a delivery", map[string]any{"deliveries": delivery}, 400, "invalid_state_write"},
		{"with a blob", map[string]any{"blob": blobJSON(6, 2, f.ledger.Envelope(f.device, 2)), "expected_checksum_sha256": f.checksum(t)}, 400, "invalid_state_write"},
		{"with an entry", map[string]any{"entries": signedJSON(entry)}, 400, "invalid_state_write"},
		{"as a start-over", map[string]any{"operation": "start_over", "current_password": ownerPassword}, 400, "invalid_state_write"},
		{"without an expected entry", map[string]any{"expected_registry_hash": nil}, 400, "invalid_state_write"},
		{"without an expected generation", map[string]any{"expected_generation": nil}, 400, "invalid_state_write"},
		{"naming no package", map[string]any{"package_replacement": map[string]any{"sig": replacement["sig"]}}, 400, "invalid_state_write"},
		{"naming a package in uppercase", map[string]any{"package_replacement": map[string]any{"replaces": strings.Repeat("AB", 32), "sig": replacement["sig"]}}, 400, "invalid_state_write"},
		{"with an unknown member", map[string]any{"package_replacement": map[string]any{"replaces": replacement["replaces"], "sig": replacement["sig"], "force": true}}, 400, "invalid_json"},
		{"with a delivery for the package", map[string]any{"recovery_package": delivery[0]}, 400, "invalid_recovery_package"},
		{"at another entry", map[string]any{"expected_registry_hash": strings.Repeat("0", 64)}, 409, "registry_conflict"},
		{"at another generation", map[string]any{"expected_generation": 2}, 409, "stale_generation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.refuse(t, http.MethodPost, "/sync/state", with(good, tc.change), tc.status, tc.key)
		})
	}

	// Nothing is stored that it could replace, whatever the request names.
	f.exec(t, `DELETE FROM recovery_packages_v2`)
	f.refuse(t, http.MethodPost, "/sync/state", good, http.StatusConflict, "recovery_package_conflict")
	f.refuse(t, http.MethodPost, "/sync/state", f.replacePackage(f.device, nil), http.StatusConflict, "recovery_package_conflict")

	// On an account without a registry there is no entry to follow.
	empty := newStateFixture(t, serverTestOptions{})
	empty.refuse(t, http.MethodPost, "/sync/state", with(good, map[string]any{"expected_registry_hash": head, "expected_generation": 0}), http.StatusConflict, "registry_conflict")
}

// The write brings no entry, so while the bridge's remembered one is missing it
// is refused, and the wait goes on. It spends no permission.
func TestAPackageReplacementNeitherSettlesNorSkipsTheNamedEntry(t *testing.T) {
	f := newManagedStateFixture(t, serverTestOptions{}).setUp(t)
	kept := &registrytest.Ledger{Phrase: f.ledger.Phrase, Entries: slices.Clone(f.ledger.Entries)}
	head := f.ledger.Newest().HashHex()
	entry := f.ledger.AddDevice(f.device, registrytest.NewDevice())
	if !f.named(t, f.ledger.Newest()).NamedEntryMissing {
		t.Fatal("the entry is not missed")
	}

	whole := f.ledger
	f.ledger = kept
	f.refuse(t, http.MethodPost, "/sync/state", f.replacePackage(f.device, f.storedPackage(t)), http.StatusConflict, "named_entry_missing")
	f.ledger = whole
	if !f.named(t, f.ledger.Newest()).NamedEntryMissing {
		t.Fatal("the refused write ended the wait")
	}

	f.post(t, map[string]any{
		"operation": "append", "entries": signedJSON(entry), "deliveries": signedJSON(f.ledger.DeliverAll(f.device)...),
		"expected_registry_hash": head, "expected_generation": 1,
	}, http.StatusOK)
	next := registrytest.NewPhrase()
	permission := permit(t, f.handler, managedStateAccount, "phrase_change", next)
	replacement := with(f.replacePackage(f.device, f.storedPackage(t)), map[string]any{"permission": permission})
	requireStored(t, f, f.post(t, replacement, http.StatusOK), 1)
	head = f.ledger.Newest().HashHex()
	change := f.ledger.ChangePhrase(f.device, next)
	f.post(t, with(stateChange(f.ledger, f.device, 2, change), map[string]any{
		"expected_registry_hash": head, "expected_generation": 1, "expected_checksum_sha256": f.checksum(t), "permission": permission,
	}), http.StatusOK)
}

func TestAPackageReplacementIsRefusedWithoutTheBridgesPermissions(t *testing.T) {
	f := newManagedStateFixture(t, serverTestOptions{}).setUp(t)
	request := f.replacePackage(f.device, f.storedPackage(t))
	f.exec(t, `UPDATE accounts SET bridge_state_writes = 0`)
	f.refuse(t, http.MethodPost, "/sync/state", request, http.StatusForbidden, "managed_account_step_up")
}

func TestAPackageReplacementHasItsOwnWordInTheLog(t *testing.T) {
	var sink bytes.Buffer
	f := newStateFixture(t, serverTestOptions{logger: logging.NewJSONLogger(&sink)}).setUp(t)
	request := f.replacePackage(f.device, f.storedPackage(t))
	for _, want := range []map[string]any{
		{"status": http.StatusOK, "error_code": nil},
		{"status": http.StatusConflict, "error_code": "recovery_package_conflict"},
	} {
		sink.Reset()
		f.post(t, request, want["status"].(int))
		entry := findAuditEntry(auditEntries(t, sink.String()), "state_write")
		if entry["operation"] != "package_replacement" || entry["error_code"] != want["error_code"] || entry["account_id"] != f.owner.AccountID {
			t.Fatalf("logged %v", entry)
		}
	}
}
