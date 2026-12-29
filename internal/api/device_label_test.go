package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// attachBodies are the ways a client can speak of the label. Absent stands for
// a body without the field.
var attachBodies = map[string]struct {
	label  any
	stored string
}{
	"missing":     {nil, ""},
	"empty":       {"", ""},
	"only spaces": {"   ", ""},
	"shortest":    {"P7", "P7"},
	"longest":     {strings.Repeat("L", services.MaxDeviceLabelBytes), strings.Repeat("L", services.MaxDeviceLabelBytes)},
}

// attachedLabel attaches the device and returns the label of the answer, which
// always carries the field.
func attachedLabel(t *testing.T, handler http.Handler, token, deviceID string, label any) string {
	t.Helper()
	response := performJSONRequest(t, handler, http.MethodPost, "/sync/devices",
		with(map[string]any{"device_id": deviceID}, map[string]any{"device_label": label}), token, http.StatusOK)
	return labelField(t, response.Body.Bytes())
}

func labelField(t *testing.T, body []byte) string {
	t.Helper()
	var device map[string]json.RawMessage
	decodeResponse(t, body, &device)
	var label *string
	if err := json.Unmarshal(device["device_label"], &label); err != nil || label == nil {
		t.Fatalf("device_label is no text in %s", body)
	}
	return *label
}

func listedLabels(t *testing.T, handler http.Handler, token string) map[string]string {
	t.Helper()
	var list struct {
		Devices []json.RawMessage `json:"devices"`
	}
	decodeResponse(t, performJSONRequest(t, handler, http.MethodGet, "/sync/devices", nil, token, http.StatusOK).Body.Bytes(), &list)
	labels := map[string]string{}
	for _, device := range list.Devices {
		var named struct {
			DeviceID string `json:"device_id"`
		}
		decodeResponse(t, device, &named)
		labels[named.DeviceID] = labelField(t, device)
	}
	return labels
}

func TestAttachTakesADeviceWithoutALabel(t *testing.T) {
	const deviceID = "device-abcd1234"
	for name, tc := range attachBodies {
		t.Run(name, func(t *testing.T) {
			handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 100})
			token := registerOwner(t, handler).SessionToken
			if got := attachedLabel(t, handler, token, deviceID, tc.label); got != tc.stored {
				t.Fatalf("answer names the device %q, want %q", got, tc.stored)
			}
			if got, found := listedLabels(t, handler, token)[deviceID]; !found || got != tc.stored {
				t.Fatalf("the list names the device %q (%v), want %q", got, found, tc.stored)
			}
			performJSONRequest(t, handler, http.MethodDelete, "/sync/devices/"+deviceID, nil, token, http.StatusOK)
		})
	}

	handler := newTestServer(t)
	token := registerOwner(t, handler).SessionToken
	for _, label := range []string{"P", " P ", strings.Repeat("L", services.MaxDeviceLabelBytes+1)} {
		response := performJSONRequest(t, handler, http.MethodPost, "/sync/devices",
			map[string]string{"device_id": deviceID, "device_label": label}, token, http.StatusBadRequest)
		expectErrorKey(t, response.Body.Bytes(), "invalid_device")
	}
}

// The first registry entry clears the names of all the account's devices, and
// no later attach stores one. The backup and the registry stay as they are, and
// another account keeps its names.
func TestAnAccountWithARegistryStoresNoDeviceLabel(t *testing.T) {
	const deviceID, otherID = "device-abcd1234", "device-efgh5678"
	f := newStateFixture(t, serverTestOptions{})
	token := f.owner.SessionToken
	stranger := registerAccountFrom(t, f.handler, "stranger@example.com", "203.0.113.9:4000")
	attachTestDevice(t, f.handler, stranger, deviceID, "Stranger's phone")
	attachTestDevice(t, f.handler, token, deviceID, "Pixel 7")
	attachTestDevice(t, f.handler, loginOwnerSession(t, f.handler), otherID, "Tablet")

	f.setUp(t)
	requireNoLabels := func(want int) {
		t.Helper()
		labels := listedLabels(t, f.handler, token)
		if len(labels) != want {
			t.Fatalf("%d devices listed, want %d", len(labels), want)
		}
		for id, label := range labels {
			if label != "" {
				t.Fatalf("%s is still named %q", id, label)
			}
		}
	}
	requireNoLabels(2)

	before := syncState(t, f.handler, token)
	for name, tc := range attachBodies {
		if got := attachedLabel(t, f.handler, token, deviceID, tc.label); got != "" {
			t.Fatalf("%s: the answer names the device %q", name, got)
		}
		requireNoLabels(2)
	}
	attachTestDevice(t, f.handler, loginOwnerSession(t, f.handler), "device-new12345", "New phone")
	requireNoLabels(3)
	if after := syncState(t, f.handler, token); after != before {
		t.Fatal("an attach changed the backup or the registry")
	}

	// A row an operator or an older copy left with a name can still go.
	f.exec(t, `UPDATE devices SET device_label = 'Tablet' WHERE device_id = '`+otherID+`'`)
	if got := listedLabels(t, f.handler, token)[otherID]; got != "Tablet" {
		t.Fatalf("an old label is listed as %q", got)
	}
	performJSONRequest(t, f.handler, http.MethodDelete, "/sync/devices/"+otherID, nil, token, http.StatusOK)
	requireNoLabels(2)

	if got := listedLabels(t, f.handler, stranger)[deviceID]; got != "Stranger's phone" {
		t.Fatalf("another account's device is named %q", got)
	}
}

// The names and the first entry change together or not at all, whether the
// clearing itself fails or a step after it.
func TestAFailedStateWriteKeepsTheDeviceLabels(t *testing.T) {
	const deviceID = "device-abcd1234"
	for _, step := range []string{"UPDATE ON devices", "INSERT ON encrypted_blobs"} {
		t.Run(step, func(t *testing.T) {
			f := newStateFixture(t, serverTestOptions{})
			token := f.owner.SessionToken
			attachTestDevice(t, f.handler, token, deviceID, "Pixel 7")
			before := syncState(t, f.handler, token)
			f.exec(t, `CREATE TRIGGER fault BEFORE `+step+` BEGIN SELECT RAISE(ABORT, 'injected'); END`)
			f.post(t, stateChange(f.ledger, f.device, 1, f.ledger.Entries...), http.StatusInternalServerError)
			if got := listedLabels(t, f.handler, token)[deviceID]; got != "Pixel 7" {
				t.Fatalf("the device is named %q", got)
			}
			if after := syncState(t, f.handler, token); after != before {
				t.Fatal("a failed write changed the backup or the registry")
			}
		})
	}
}

// A managed account whose registry was lost with a restored database counts as
// one that has it.
func TestALostRegistryStoresNoDeviceLabelEither(t *testing.T) {
	const deviceID = "device-abcd1234"
	f := newManagedStateFixture(t, serverTestOptions{}).setUp(t)
	f.loseSyncState(t)
	f.named(t, f.ledger.Newest())
	f.owner.SessionToken = mintManaged(t, f.handler, managedStateAccount, nil).SessionToken
	if got := attachedLabel(t, f.handler, f.owner.SessionToken, deviceID, "Pixel 7"); got != "" {
		t.Fatalf("the answer names the device %q", got)
	}
}

func TestAnAttachSurfacesAFailedRegistryLookup(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{})
	dropTable(t, f.dbPath, "managed_expected_entries")
	response := performJSONRequest(t, f.handler, http.MethodPost, "/sync/devices",
		map[string]string{"device_id": "device-abcd1234", "device_label": "Pixel 7"}, f.owner.SessionToken, http.StatusInternalServerError)
	expectErrorKey(t, response.Body.Bytes(), "internal_error")

	raw, err := sql.Open("sqlite", f.dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = raw.Close() }()
	var devices int
	if err := raw.QueryRow(`SELECT COUNT(1) FROM devices`).Scan(&devices); err != nil || devices != 0 {
		t.Fatalf("%d devices stored, %v", devices, err)
	}
}
