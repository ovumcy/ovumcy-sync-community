package api

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

const registryTestDevice = "614760fd7d4c99dd916452cbf3183c1f"

type registryPayload struct {
	Newest *struct {
		Seq       int64  `json:"seq"`
		EntryHash string `json:"entry_hash"`
	} `json:"newest"`
	Entries []map[string]string `json:"entries"`
}

// seedRegistry writes entry bodies, one delivery and a recovery package for
// the account through a second connection. The bytes are no signed objects, so
// the write route would refuse them. The second entry carries a co-signature.
func seedRegistry(t *testing.T, dbPath, accountID string, bodies ...[]byte) {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = raw.Close() }()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(query, args...); err != nil {
			t.Fatalf("seed registry: %v", err)
		}
	}
	exec(`PRAGMA busy_timeout = 5000;`)
	for seq, body := range bodies {
		var cosig any
		if seq == 1 {
			cosig = "cosig-1"
		}
		exec(`INSERT INTO device_registry_entries (account_id, seq, epoch, entry_hash, body, sig, cosig) VALUES (?, ?, 1, ?, ?, 'sig', ?)`,
			accountID, seq, strings.Repeat(string(rune('a'+seq%26)), 64), body, cosig)
	}
	exec(`INSERT INTO epoch_key_deliveries (account_id, recipient_id, epoch, body, sig) VALUES (?, ?, 1, ?, 'sig-delivery')`,
		accountID, registryTestDevice, []byte("sealed to a device"))
	exec(`INSERT INTO recovery_packages_v2 (account_id, recovery_key_id, epoch, body, sig) VALUES (?, ?, 1, ?, 'sig-package')`,
		accountID, strings.Repeat("e", 32), []byte("sealed to the phrase"))
}

func readRegistry(t *testing.T, handler http.Handler, path, token string) registryPayload {
	t.Helper()
	response := performJSONRequest(t, handler, http.MethodGet, path, nil, token, http.StatusOK)
	if got := response.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("%s: Cache-Control = %q", path, got)
	}
	var payload registryPayload
	decodeResponse(t, response.Body.Bytes(), &payload)
	return payload
}

func TestRegistryReadsReturnTheStoredBytesToTheirAccountOnly(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{store: store, authRateLimitCount: 100})
	owner := registerOwner(t, handler)
	stranger := registerAccountFrom(t, handler, "stranger@example.com", "203.0.113.9:4000")
	bodies := [][]byte{{0x00, 0xff, '<', '&'}, []byte("second"), []byte("third")}
	seedRegistry(t, dbPath, owner.AccountID, bodies...)

	page := readRegistry(t, handler, "/sync/registry", owner.SessionToken)
	if page.Newest == nil || page.Newest.Seq != 2 || page.Newest.EntryHash != strings.Repeat("c", 64) || len(page.Entries) != 3 {
		t.Fatalf("unexpected registry: %#v", page)
	}
	for seq, entry := range page.Entries {
		body, err := base64.StdEncoding.DecodeString(entry["body"])
		if err != nil || !bytes.Equal(body, bodies[seq]) || entry["sig"] != "sig" {
			t.Fatalf("entry %d = %#v, %v", seq, entry, err)
		}
		if _, has := entry["cosig"]; has != (seq == 1) {
			t.Fatalf("entry %d: cosig present = %v", seq, has)
		}
	}
	if tail := readRegistry(t, handler, "/sync/registry?from_seq=2", owner.SessionToken); len(tail.Entries) != 1 || tail.Newest.Seq != 2 {
		t.Fatalf("tail: %#v", tail)
	}
	if past := readRegistry(t, handler, "/sync/registry?from_seq=3", owner.SessionToken); past.Entries == nil || len(past.Entries) != 0 || past.Newest == nil {
		t.Fatalf("past the newest entry: %#v", past)
	}

	var delivery, wrapped map[string]any
	deliveryPath := "/sync/registry/delivery?device_id=" + registryTestDevice
	decodeResponse(t, performJSONRequest(t, handler, http.MethodGet, deliveryPath, nil, owner.SessionToken, http.StatusOK).Body.Bytes(), &delivery)
	if delivery["body"] != base64.StdEncoding.EncodeToString([]byte("sealed to a device")) || delivery["sig"] != "sig-delivery" {
		t.Fatalf("unexpected delivery: %#v", delivery)
	}
	decodeResponse(t, performJSONRequest(t, handler, http.MethodGet, "/sync/recovery-package", nil, owner.SessionToken, http.StatusOK).Body.Bytes(), &wrapped)
	object, _ := wrapped["package"].(map[string]any)
	if wrapped["recovery_key_id"] != strings.Repeat("e", 32) || object["sig"] != "sig-package" ||
		object["body"] != base64.StdEncoding.EncodeToString([]byte("sealed to the phrase")) {
		t.Fatalf("unexpected recovery package: %#v", wrapped)
	}

	// Another account sees none of it.
	if other := readRegistry(t, handler, "/sync/registry", stranger); other.Newest != nil || other.Entries == nil || len(other.Entries) != 0 {
		t.Fatalf("another account reads %#v", other)
	}
	response := performJSONRequest(t, handler, http.MethodGet, deliveryPath, nil, stranger, http.StatusNotFound)
	expectErrorKey(t, response.Body.Bytes(), "delivery_not_found")
	response = performJSONRequest(t, handler, http.MethodGet, "/sync/recovery-package", nil, stranger, http.StatusNotFound)
	expectErrorKey(t, response.Body.Bytes(), "recovery_package_not_found")
}

// A chain larger than one page is read whole by following seq.
func TestRegistryReadIsPagedBySize(t *testing.T) {
	store, dbPath := newFileBackedTestStore(t)
	handler := newTestServerWithOptions(t, serverTestOptions{store: store, authRateLimitCount: 100})
	owner := registerOwner(t, handler)
	bodies := make([][]byte, 20)
	for i := range bodies {
		bodies[i] = bytes.Repeat([]byte{byte(i)}, 64<<10)
	}
	seedRegistry(t, dbPath, owner.AccountID, bodies...)

	first := readRegistry(t, handler, "/sync/registry", owner.SessionToken)
	if len(first.Entries) != 16 || first.Newest.Seq != 19 {
		t.Fatalf("first page holds %d entries, newest %d", len(first.Entries), first.Newest.Seq)
	}
	second := readRegistry(t, handler, "/sync/registry?from_seq=16", owner.SessionToken)
	if got := len(first.Entries) + len(second.Entries); got != 20 {
		t.Fatalf("two pages hold %d entries", got)
	}
}

func TestRegistryReadsRefuseBadQueries(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 100})
	token := registerOwner(t, handler).SessionToken
	paths := []string{"/sync/registry/delivery"}
	for _, value := range []string{"", "-1", "1.0", "x", "9223372036854775808"} {
		paths = append(paths, "/sync/registry?from_seq="+url.QueryEscape(value), "/sync/header-log?from_counter="+url.QueryEscape(value))
	}
	for _, value := range []string{"recovery", strings.ToUpper(registryTestDevice), registryTestDevice[:30], registryTestDevice + "00"} {
		paths = append(paths, "/sync/registry/delivery?device_id="+value)
	}
	for _, path := range paths {
		response := performJSONRequest(t, handler, http.MethodGet, path, nil, token, http.StatusBadRequest)
		expectErrorKey(t, response.Body.Bytes(), "invalid_registry_query")
	}
}

func TestRegistryReadsNeedASession(t *testing.T) {
	handler := newTestServer(t)
	for _, path := range []string{"/sync/registry", "/sync/registry/delivery?device_id=" + registryTestDevice, "/sync/recovery-package", "/sync/header-log"} {
		performJSONRequest(t, handler, http.MethodGet, path, nil, "", http.StatusUnauthorized)
	}
}

// The query is not part of the limiter key, so varying it opens no new budget.
func TestRegistryReadsAreRateLimitedPerAccount(t *testing.T) {
	for _, paths := range [][2]string{
		{"/sync/registry", "/sync/registry?from_seq=1"},
		{"/sync/registry/delivery?device_id=" + registryTestDevice, "/sync/registry/delivery?device_id=" + strings.Repeat("ab", 16)},
		{"/sync/recovery-package", "/sync/recovery-package"},
		{"/sync/header-log", "/sync/header-log?from_counter=1"},
	} {
		handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 1})
		token := registerOwner(t, handler).SessionToken
		if first := serveJSON(t, handler, http.MethodGet, paths[0], nil, token); first.Code == http.StatusTooManyRequests {
			t.Fatalf("%s: the first read is refused", paths[0])
		}
		assertRateLimited(t, performJSONRequest(t, handler, http.MethodGet, paths[1], nil, token, http.StatusTooManyRequests))
	}
}

func TestRegistryReadStoreFailuresAreInternal(t *testing.T) {
	for path, table := range map[string]string{
		"/sync/registry": "device_registry_entries",
		"/sync/registry/delivery?device_id=" + registryTestDevice: "epoch_key_deliveries",
		"/sync/recovery-package":                                  "recovery_packages_v2",
		"/sync/header-log":                                        "backup_headers",
	} {
		store, dbPath := newFileBackedTestStore(t)
		handler := newTestServerWithOptions(t, serverTestOptions{store: store})
		token := registerOwner(t, handler).SessionToken
		dropTable(t, dbPath, table)
		response := performJSONRequest(t, handler, http.MethodGet, path, nil, token, http.StatusInternalServerError)
		expectErrorKey(t, response.Body.Bytes(), "internal_error")
	}
}

// A managed account has no password to change its phrase or start over with, so
// it is not told protocol 2 or a part of it until its bridge issues permissions
// (TestProtocolTwoOpensWithTheBridgesPermissions).
func TestCapabilitiesListTheProtocolsAnAccountCanUseInFull(t *testing.T) {
	handler := newTestServer(t)
	managed := provisionManagedAccountWithData(t, handler, "managedacct4321")
	type advertised struct {
		protocols []int
		features  []string
	}
	for token, want := range map[string]advertised{
		registerOwner(t, handler).SessionToken: {[]int{1, 2}, []string{"header_log"}}, managed: {[]int{1}, []string{}},
	} {
		var document struct {
			ProtocolVersions []int     `json:"protocol_versions"`
			Features         *[]string `json:"features"`
		}
		response := performJSONRequest(t, handler, http.MethodGet, "/sync/capabilities", nil, token, http.StatusOK)
		decodeResponse(t, response.Body.Bytes(), &document)
		if !slices.Equal(document.ProtocolVersions, want.protocols) || document.Features == nil || !slices.Equal(*document.Features, want.features) {
			t.Fatalf("unexpected protocol advertisement: %s", response.Body.String())
		}
	}
}
