package opaquejudge

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	judge "github.com/bytemare/opaque"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/opaque"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry/registrytest"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// The actions of a signed-in account that ask for its password again, with a
// proof in the place of the password.

const newPassword = "another pass phrase of the owner"

// member is a signed-in account with a registration record.
type member struct {
	*routes
	login, id, session, recoveryCode string
	secret                           []byte
}

func (r *routes) member(login string) *member {
	r.t.Helper()
	answer := r.register(login, ownerPassword)
	wants(r.t, answer, http.StatusCreated, "")
	got := decode(r.t, answer)
	return &member{
		routes: r, login: login, id: got["account_id"].(string),
		session: got["session_token"].(string), recoveryCode: got["recovery_code"].(string),
	}
}

func (m *member) call(method, path string, body []byte, edit func(*http.Request)) *httptest.ResponseRecorder {
	return m.send(path, body, func(request *http.Request) {
		request.Method = method
		request.Header.Set("Authorization", "Bearer "+m.session)
		if edit != nil {
			edit(request)
		}
	})
}

// again is another session of the same account.
func (m *member) again() *member {
	m.t.Helper()
	other := *m
	answer := m.signIn(m.login)
	wants(m.t, answer, http.StatusOK, "")
	got := decode(m.t, answer)
	if other.session = got["session_token"].(string); other.session == "" {
		m.t.Fatalf("no session: %v", got)
	}
	return &other
}

// code is a current code of the second factor, good once more.
func (m *member) code() string {
	m.t.Helper()
	m.exec(`UPDATE accounts SET totp_last_used_step = 0 WHERE id = ?`, m.id)
	return security.GenerateTOTPCode(m.secret, time.Now().Unix()/30)
}

func (m *member) enrollTOTP() {
	m.t.Helper()
	answer := m.act(actions["totp-enroll"])
	wants(m.t, answer, http.StatusOK, "")
	secret, err := security.DecodeTOTPSecretBase32(decode(m.t, answer)["secret_base32"].(string))
	must(m.t, err)
	m.secret = secret
	answer = m.call(http.MethodPost, "/auth/totp/verify", encode(m.t, map[string]string{"code": m.code()}), nil)
	wants(m.t, answer, http.StatusOK, "")
	if code, ok := decode(m.t, answer)["recovery_code"].(string); ok {
		m.recoveryCode = code
	}
}

// holdReset asks for a reset with the recovery code and without the second
// factor, which is held.
func (m *member) holdReset() {
	m.t.Helper()
	answer := m.post("/auth/forgot-password", map[string]string{"login": m.login, "recovery_code": m.recoveryCode})
	wants(m.t, answer, http.StatusOK, "")
	token := decode(m.t, answer)["reset_token"].(string)
	wants(m.t, m.post("/auth/reset-password", map[string]string{"reset_token": token, "new_password": "the pass phrase of a thief"}), http.StatusOK, "")
	if m.count(`SELECT COUNT(*) FROM pending_password_resets WHERE account_id = ?`, m.id) != 1 {
		m.t.Fatal("no reset is held")
	}
}

// stored is everything the actions can change. The time of a request is left out,
// and a code's step: a refused request may have used one.
func (r *routes) stored() string {
	r.t.Helper()
	var tables []string
	rows, err := r.raw.Query(`SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)
	must(r.t, err)
	for rows.Next() {
		var name string
		must(r.t, rows.Scan(&name))
		tables = append(tables, name)
	}
	must(r.t, rows.Err())
	must(r.t, rows.Close())

	var all strings.Builder
	for _, table := range tables {
		if table == "opaque_used_tickets" || table == "totp_failure_windows" {
			continue
		}
		rows, err := r.raw.Query(`SELECT * FROM "` + table + `"`)
		must(r.t, err)
		columns, err := rows.Columns()
		must(r.t, err)
		for rows.Next() {
			values, into := make([]any, len(columns)), make([]any, len(columns))
			for i := range values {
				into[i] = &values[i]
			}
			must(r.t, rows.Scan(into...))
			for i, column := range columns {
				if !slices.Contains([]string{"totp_last_used_step", "last_seen_at", "last_active_at"}, column) {
					fmt.Fprintf(&all, "%s.%s=%v\n", table, column, values[i])
				}
			}
		}
		must(r.t, rows.Err())
		must(r.t, rows.Close())
	}
	return all.String()
}

type action struct {
	purpose, method, path, target string
	// factor: the account has a second factor, and asked says that the action
	// asks for its code beside the password.
	factor, asked bool
	prepare       func(m *member)
	body          map[string]any
}

func recoveryKey() map[string]any {
	return map[string]any{
		"algorithm": "xchacha20poly1305", "kdf": "bip39_seed_hkdf_sha256", "mnemonic_word_count": 12,
		"wrap_nonce_hex": strings.Repeat("a", 48), "wrapped_master_key_hex": strings.Repeat("b", 96),
		"phrase_fingerprint_hex": strings.Repeat("c", 16),
	}
}

func blob(schema int, ciphertext []byte) map[string]any {
	checksum := sha256.Sum256(ciphertext)
	return map[string]any{
		"schema_version": schema, "generation": 1, "checksum_sha256": hex.EncodeToString(checksum[:]),
		"ciphertext_base64": base64.StdEncoding.EncodeToString(ciphertext),
	}
}

func signed(objects ...registry.Signed) []map[string]any {
	encoded := make([]map[string]any, 0, len(objects))
	for _, object := range objects {
		encoded = append(encoded, map[string]any{"body": base64.StdEncoding.EncodeToString(object.Body), "sig": object.Sig})
	}
	return encoded
}

// firstState is a write of a whole new list of devices over an empty account.
func firstState(operation string) (*registrytest.Ledger, registrytest.Party, map[string]any) {
	device := registrytest.NewDevice()
	ledger := registrytest.NewLedger(registrytest.NewPhrase(), device)
	return ledger, device, map[string]any{
		"operation": operation, "entries": signed(ledger.Entries...), "deliveries": signed(ledger.DeliverAll(device)...),
		"recovery_package": signed(ledger.Deliver(device, registry.Recovery))[0], "blob": blob(6, ledger.Envelope(device, 1)),
		"expected_registry_hash": nil, "expected_generation": 0, "expected_checksum_sha256": nil,
	}
}

func startOver() map[string]any {
	_, _, body := firstState("start_over")
	return body
}

func attachTablet(m *member) {
	m.t.Helper()
	tablet := *m
	tablet.session = "session-of-the-tablet"
	m.exec(`INSERT INTO sessions (id, account_id, token_hash, created_at, last_seen_at, expires_at) SELECT 'tablet', account_id, ?, created_at, last_seen_at, expires_at FROM sessions WHERE account_id = ? LIMIT 1`,
		security.HashToken(tablet.session), m.id)
	body := encode(m.t, map[string]string{"device_id": "tablet-abcd1234", "device_label": "Tablet"})
	wants(m.t, tablet.call(http.MethodPost, "/sync/devices", body, nil), http.StatusOK, "")
}

// actions are the fields current_password of the API, one by one.
var actions = map[string]action{
	"change-password": {purpose: "change-password", method: http.MethodPost, path: "/auth/change-password", factor: true, asked: true},
	"recovery-code":   {purpose: "recovery-code", method: http.MethodPost, path: "/auth/recovery-code/regenerate", factor: true, asked: true},
	"totp-enroll":     {purpose: "totp-enroll", method: http.MethodPost, path: "/auth/totp/enroll"},
	"totp-disable":    {purpose: "totp-disable", method: http.MethodPost, path: "/auth/totp/disable", factor: true, asked: true},
	"delete-account":  {purpose: "delete-account", method: http.MethodDelete, path: "/account", factor: true, asked: true},
	"cancel-reset": {purpose: "cancel-reset", method: http.MethodDelete, path: "/account/pending-reset", factor: true, asked: true,
		prepare: (*member).holdReset},
	"remove-device": {purpose: "remove-device", method: http.MethodDelete, path: "/sync/devices/tablet-abcd1234", target: "tablet-abcd1234",
		factor: true, asked: true, prepare: attachTablet},
	"recovery-key": {purpose: "recovery-key", method: http.MethodPut, path: "/sync/recovery-key", factor: true, asked: true, body: recoveryKey()},
	"state-write":  {purpose: "state-write", method: http.MethodPost, path: "/sync/state", factor: true, asked: true, body: startOver()},
	"rekey": {purpose: "rekey", method: http.MethodPut, path: "/sync/rekey", factor: true, asked: true,
		body: map[string]any{"recovery_key": recoveryKey(), "blob": blob(5, []byte("a backup")), "expected_generation": 0}},
}

// begin sends the first request of a proof for purpose. The new password of a
// password change comes with it.
func (m *member) begin(purpose, password string) (*stepUp, *httptest.ResponseRecorder) {
	m.t.Helper()
	client, ke1 := ke1To(m.t, purpose, serverName, password)
	step := &stepUp{begun: begun{client: client}, purpose: purpose}
	payload := map[string]string{"purpose": purpose, "ke1": ke1, "server_name": serverName}
	if purpose == "change-password" {
		step.next = newClient(m.t, "")
		request, err := step.next.RegistrationInit([]byte(newPassword))
		must(m.t, err)
		step.request = request.Serialize()
		payload["registration_request"] = b64(step.request)
	}
	answer := m.call(http.MethodPost, "/auth/opaque/start", encode(m.t, payload), nil)
	if answer.Code != http.StatusOK {
		return nil, answer
	}
	got := decode(m.t, answer)
	step.ticket, step.ke2 = got["ticket"].(string), got["ke2"].(string)
	if step.next != nil {
		step.response, step.mac = got["registration_response"].(string), got["registration_mac"].(string)
	} else if got["registration_response"] != nil || got["registration_mac"] != nil {
		m.t.Fatalf("a record nobody asked for: %v", got)
	}
	return step, answer
}

// stepUp is a proof whose first request is answered.
type stepUp struct {
	begun
	purpose       string
	next          *judge.Client
	request       []byte
	response, mac string
}

func (m *member) begun(purpose string) *stepUp {
	m.t.Helper()
	step, answer := m.begin(purpose, ownerPassword)
	wants(m.t, answer, http.StatusOK, "")
	return step
}

// body is what the second request of a sends for step.
func (m *member) body(a action, step *stepUp) map[string]any {
	m.t.Helper()
	body := maps.Clone(a.body)
	if body == nil {
		body = map[string]any{}
	}
	if m.secret != nil && a.asked {
		body["code"] = m.code()
	}
	if step != nil && step.next != nil {
		body["registration_record"] = newRecord(m.t, step.next, step.response)
	}
	return body
}

func (s *stepUp) header(t *testing.T, target string, body []byte) string {
	t.Helper()
	proof, _, err := s.proofTo(t, s.purpose, target, body)
	must(t, err)
	return proof
}

// act does a with a proof, as an app does.
func (m *member) act(a action) *httptest.ResponseRecorder {
	m.t.Helper()
	step := m.begun(a.purpose)
	body := encode(m.t, m.body(a, step))
	return m.call(a.method, a.path, body, proofOf(step.header(m.t, a.target, body)))
}

// ready is an account on which a can be done.
func (r *routes) ready(a action) *member {
	r.t.Helper()
	m := r.member(owner)
	if a.factor {
		m.enrollTOTP()
	}
	if a.prepare != nil {
		a.prepare(m)
	}
	return m
}

func TestAProofTakesThePlaceOfThePassword(t *testing.T) {
	for name, a := range actions {
		t.Run(name, func(t *testing.T) {
			r := newRoutes(t, routeOptions{limit: 100})
			m := r.ready(a)
			other := r.member("other@example.com")
			if name == "cancel-reset" {
				other.enrollTOTP()
				other.holdReset()
			}
			before := r.stored()

			refused := func(what string, answer *httptest.ResponseRecorder, status int, key string) {
				t.Helper()
				if answer.Code != status || decode(t, answer)["error"] != key {
					t.Errorf("%s: got %d %s, want %d %s", what, answer.Code, answer.Body, status, key)
				}
				if r.stored() != before {
					t.Fatalf("%s changed something", what)
				}
			}
			// with sends the body of a, changed by edit, and the proof of step for it.
			with := func(step *stepUp, target string, edit func(map[string]any)) *httptest.ResponseRecorder {
				t.Helper()
				payload := m.body(a, step)
				if edit != nil {
					edit(payload)
				}
				body := encode(t, payload)
				return m.call(a.method, a.path, body, proofOf(step.header(t, target, body)))
			}
			without := func(password string) *httptest.ResponseRecorder {
				payload := m.body(a, nil)
				if password != "" {
					payload["current_password"] = password
				}
				if name == "change-password" {
					payload["new_password"] = newPassword
				}
				return m.call(a.method, a.path, encode(t, payload), nil)
			}
			refused("the password itself", without(ownerPassword), http.StatusConflict, "password_proof_required")
			refused("nothing", without(""), http.StatusUnauthorized, "invalid_current_password")

			another := "recovery-code"
			if name == another {
				another = "rekey"
			}
			step := m.begun(another)
			body := encode(t, m.body(a, nil))
			refused("the proof for another action", m.call(a.method, a.path, body, proofOf(step.header(t, a.target, body))), http.StatusConflict, "proof_expired")
			signIn, answer := r.start(owner, ownerPassword, "")
			wants(t, answer, http.StatusOK, "")
			proof, err := signIn.proof(t, body)
			must(t, err)
			refused("the proof of a sign-in", m.call(a.method, a.path, body, proofOf(proof)), http.StatusConflict, "proof_expired")
			refused("the proof for another target", with(m.begun(a.purpose), "another", nil), http.StatusUnauthorized, "invalid_current_password")

			step = m.begun(a.purpose)
			body = encode(t, m.body(a, step))
			header := proofOf(step.header(t, a.target, body))
			refused("another byte", m.call(a.method, a.path, append(slices.Clone(body), ' '), header), http.StatusUnauthorized, "invalid_current_password")
			refused("a used proof", m.call(a.method, a.path, body, header), http.StatusConflict, "proof_used")

			step = m.begun(a.purpose)
			refused("a wrong KE3", m.call(a.method, a.path, body, proofOf(step.ticket+"."+b64(random(32))+"."+b64(random(32)))), http.StatusUnauthorized, "invalid_current_password")
			refused("no proof", m.call(a.method, a.path, body, proofOf("")), http.StatusBadRequest, "invalid_proof")
			refused("two proofs", m.call(a.method, a.path, body, func(request *http.Request) {
				proof := step.header(t, a.target, body)
				request.Header["Ovumcy-Proof"] = []string{proof, proof}
			}), http.StatusBadRequest, "invalid_proof")
			refused("a password beside the proof", with(m.begun(a.purpose), a.target, func(payload map[string]any) {
				payload["current_password"] = ownerPassword
			}), http.StatusBadRequest, "invalid_proof")

			step = other.begun(a.purpose)
			refused("the proof of another account", with(step, a.target, nil), http.StatusConflict, "proof_expired")

			step = m.begun(a.purpose)
			var credential string
			must(t, r.raw.QueryRow(`SELECT password_hash FROM accounts WHERE id = ?`, m.id).Scan(&credential))
			r.exec(`UPDATE accounts SET password_hash = (SELECT password_hash FROM accounts WHERE id = ?) WHERE id = ?`, other.id, m.id)
			answer = with(step, a.target, nil)
			r.exec(`UPDATE accounts SET password_hash = ? WHERE id = ?`, credential, m.id)
			refused("the proof of an earlier password", answer, http.StatusConflict, "proof_expired")

			if a.asked {
				refused("no code", with(m.begun(a.purpose), a.target, func(payload map[string]any) { delete(payload, "code") }), http.StatusUnauthorized, "totp_invalid_code")
				refused("a wrong code", with(m.begun(a.purpose), a.target, func(payload map[string]any) { payload["code"] = "x" }), http.StatusUnauthorized, "totp_invalid_code")
			}

			answer = m.act(a)
			if answer.Code/100 != 2 {
				t.Fatalf("the proof itself: %d %s", answer.Code, answer.Body)
			}
			if r.stored() == before {
				t.Fatal("the action did nothing")
			}
		})
	}
}

// The new password goes through OPAQUE in the same two requests.
func TestAPasswordChangeStoresTheNewRecord(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	m := r.member(owner)
	second := m.again()
	change := actions["change-password"]

	step := m.begun("change-password")
	_, sessionKey, err := step.proofTo(t, step.purpose, "", nil)
	must(t, err)
	mac := hmac.New(sha256.New, sessionKey)
	mac.Write([]byte("ovumcy/v2/opaque-new-record\x01"))
	mac.Write(step.request)
	mac.Write(unb64(t, step.response))
	if !hmac.Equal(mac.Sum(nil), unb64(t, step.mac)) {
		t.Fatal("registration_mac is not the server's word for the new record")
	}

	before := r.stored()
	for name, edit := range map[string]func(map[string]any){
		"no record":                 func(body map[string]any) { delete(body, "registration_record") },
		"a short record":            func(body map[string]any) { body["registration_record"] = "AAAA" },
		"a new password beside it":  func(body map[string]any) { body["new_password"] = newPassword },
		"a new password without it": func(body map[string]any) { delete(body, "registration_record"); body["new_password"] = newPassword },
	} {
		step := m.begun("change-password")
		payload := m.body(change, step)
		edit(payload)
		body := encode(t, payload)
		answer := m.call(change.method, change.path, body, proofOf(step.header(t, "", body)))
		if answer.Code != http.StatusBadRequest || decode(t, answer)["error"] != "invalid_proof" {
			t.Errorf("%s: got %d %s", name, answer.Code, answer.Body)
		}
	}
	withRecord := encode(t, map[string]string{"current_password": ownerPassword, "registration_record": step.response})
	wants(t, m.call(change.method, change.path, withRecord, nil), http.StatusBadRequest, "invalid_proof")
	if r.stored() != before {
		t.Fatal("a refused change changed something")
	}

	// Its key set is gone: the record would be of no use.
	step = m.begun("change-password")
	r.exec(`UPDATE opaque_server_keys SET key_id = 'another'`)
	body := encode(t, m.body(change, step))
	wants(t, m.call(change.method, change.path, body, proofOf(step.header(t, "", body))), http.StatusInternalServerError, "internal_error")
	r.exec(`UPDATE opaque_server_keys SET key_id = (SELECT substr(password_hash, 9, 16) FROM accounts LIMIT 1)`)
	if r.stored() != before {
		t.Fatal("a record nobody can use")
	}

	answer := m.act(change)
	wants(t, answer, http.StatusOK, "")
	if code := decode(t, answer)["recovery_code"]; code == nil || code == "" || code == m.recoveryCode {
		t.Fatalf("the new recovery code is %v", code)
	}
	wants(t, m.call(http.MethodGet, "/auth/session", nil, nil), http.StatusOK, "")
	wants(t, second.call(http.MethodGet, "/auth/session", nil, nil), http.StatusUnauthorized, "unauthorized")

	begun, answer := r.start(owner, ownerPassword, "")
	wants(t, answer, http.StatusOK, "")
	if _, err := begun.proof(t, nil); err == nil {
		t.Fatal("the old password is still good")
	}
	begun, answer = r.start(owner, newPassword, "")
	wants(t, answer, http.StatusOK, "")
	body = encode(t, map[string]string{"login": owner})
	proof, err := begun.proof(t, body)
	must(t, err)
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusOK, "")
}

// Two proofs of one password, sent at once: the second one is of a password
// that is gone.
func TestTwoPasswordChangesAtOnceStoreOneRecord(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	first := r.member(owner)
	change := actions["change-password"]
	members := []*member{first, first}
	bodies, headers := make([][]byte, 2), make([]string, 2)
	for i, m := range members {
		step := m.begun("change-password")
		bodies[i] = encode(t, m.body(change, step))
		headers[i] = step.header(t, "", bodies[i])
	}
	var wait sync.WaitGroup
	answers := make([]*httptest.ResponseRecorder, 2)
	for i, m := range members {
		wait.Go(func() { answers[i] = m.call(change.method, change.path, bodies[i], proofOf(headers[i])) })
	}
	wait.Wait()
	slices.SortFunc(answers, func(a, b *httptest.ResponseRecorder) int { return a.Code - b.Code })
	wants(t, answers[0], http.StatusOK, "")
	wants(t, answers[1], http.StatusConflict, "proof_expired")
}

func TestAStartWithASession(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100, allowedHosts: []string{"example.com", serverName}})
	m := r.member(owner)
	_, ke1 := ke1To(t, "recovery-code", serverName, ownerPassword)
	client := newClient(t, "")
	registration, err := client.RegistrationInit([]byte(newPassword))
	must(t, err)
	good := map[string]string{"purpose": "recovery-code", "ke1": ke1, "server_name": serverName}
	for name, test := range map[string]struct {
		edit   map[string]string
		status int
		key    string
	}{
		"as it should be":                       {nil, 200, ""},
		"a name":                                {map[string]string{"login": owner}, 400, "invalid_proof"},
		"a device":                              {map[string]string{"device_id": "phone"}, 400, "invalid_proof"},
		"a sign-in":                             {map[string]string{"purpose": "sign-in"}, 400, "invalid_proof"},
		"a registration":                        {map[string]string{"purpose": "register"}, 400, "invalid_proof"},
		"a reset":                               {map[string]string{"purpose": "reset"}, 400, "invalid_proof"},
		"a purpose of the other server":         {map[string]string{"purpose": "state-permission"}, 400, "invalid_proof"},
		"no purpose":                            {map[string]string{"purpose": ""}, 400, "invalid_proof"},
		"no ke1":                                {map[string]string{"ke1": ""}, 400, "invalid_proof"},
		"a record for no password change":       {map[string]string{"registration_request": b64(registration.Serialize())}, 400, "invalid_proof"},
		"a password change without a record":    {map[string]string{"purpose": "change-password"}, 400, "invalid_proof"},
		"a password change with a broken point": {map[string]string{"purpose": "change-password", "registration_request": b64(random(33)[1:])}, 400, "invalid_proof"},
		"no server name":                        {map[string]string{"server_name": ""}, 400, "invalid_proof"},
		"a server name that is not canonical":   {map[string]string{"server_name": "Sync.example.org"}, 400, "invalid_proof"},
		"another server":                        {map[string]string{"server_name": "sync.example.net"}, 403, "server_name_not_allowed"},
		"localhost":                             {map[string]string{"server_name": "localhost"}, 403, "server_name_not_allowed"},
	} {
		t.Run(name, func(t *testing.T) {
			payload := maps.Clone(good)
			maps.Copy(payload, test.edit)
			wants(t, m.call(http.MethodPost, "/auth/opaque/start", encode(t, payload), nil), test.status, test.key)
		})
	}
	wants(t, m.call(http.MethodPost, "/auth/opaque/start", []byte(`{`), nil), http.StatusBadRequest, "invalid_json")

	// An account without a usable record is told what to do.
	r.exec(`UPDATE accounts SET password_hash = replace(password_hash, substr(password_hash, 9, 16), 'ffffffffffffffff')`)
	wants(t, m.call(http.MethodPost, "/auth/opaque/start", encode(t, good), nil), http.StatusConflict, "password_reset_required")
	r.exec(`UPDATE accounts SET mode = 'managed'`)
	wants(t, m.call(http.MethodPost, "/auth/opaque/start", encode(t, good), nil), http.StatusForbidden, "managed_account_step_up")
	registered := r.post("/auth/register", map[string]string{"login": bcryptOwner, "password": ownerPassword})
	wants(t, registered, http.StatusCreated, "")
	m.session = decode(t, registered)["session_token"].(string)
	wants(t, m.call(http.MethodPost, "/auth/opaque/start", encode(t, good), nil), http.StatusConflict, "password_reset_required")
	m.session = "made-up"
	wants(t, m.call(http.MethodPost, "/auth/opaque/start", encode(t, good), nil), http.StatusUnauthorized, "unauthorized")
}

// The answer to a start tests a guess, so a stolen session has no more of them
// than of passwords, whatever the action.
func TestEveryStartWithASessionCountsUntilItsProofIsGood(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 4})
	m := r.member(owner)
	// More good ones than the budget holds; each route has a limit of its own.
	// A new recovery code ends the session.
	for range 3 {
		wants(t, m.act(actions["totp-enroll"]), http.StatusOK, "")
		wants(t, m.act(actions["recovery-code"]), http.StatusOK, "")
		again := r.signIn(owner)
		wants(t, again, http.StatusOK, "")
		m.session = decode(t, again)["session_token"].(string)
	}
	for _, purpose := range []string{"recovery-code", "delete-account", "change-password"} {
		_, answer := m.begin(purpose, "a guess")
		wants(t, answer, http.StatusOK, "")
	}
	for _, purpose := range []string{"recovery-code", "change-password", "rekey"} {
		_, answer := m.begin(purpose, "a guess")
		wants(t, answer, http.StatusTooManyRequests, "rate_limited")
		if answer.Header().Get("Retry-After") == "" {
			t.Fatal("no Retry-After")
		}
	}
	// The sign-in has a budget of its own.
	wants(t, r.signIn(owner), http.StatusOK, "")
}

// The answer to a password change tests two guesses, so with one attempt left
// there is none, and that attempt stays.
func TestAPasswordChangeCountsTwice(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 3})
	m := r.member(owner)
	// A good proof gives both back.
	wants(t, m.act(actions["change-password"]), http.StatusOK, "")
	_, answer := m.begin("change-password", ownerPassword)
	wants(t, answer, http.StatusOK, "")
	_, answer = m.begin("change-password", ownerPassword)
	wants(t, answer, http.StatusTooManyRequests, "rate_limited")
	_, answer = m.begin("recovery-code", ownerPassword)
	wants(t, answer, http.StatusOK, "")
	_, answer = m.begin("recovery-code", ownerPassword)
	wants(t, answer, http.StatusTooManyRequests, "rate_limited")
}

// A failed proof keeps the charge of its start.
func TestARefusedProofGivesNoAttemptBack(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 2})
	m := r.member(owner)
	const path = "/auth/recovery-code/regenerate"
	body := []byte(`{}`)
	step := m.begun("recovery-code")
	wants(t, m.call(http.MethodPost, path, []byte(`{ }`), proofOf(step.header(t, "", body))), http.StatusUnauthorized, "invalid_current_password")
	step = m.begun("recovery-code")
	r.exec(`UPDATE accounts SET password_hash = replace(password_hash, substr(password_hash, 9, 16), 'ffffffffffffffff')`)
	wants(t, m.call(http.MethodPost, path, body, proofOf(step.header(t, "", body))), http.StatusConflict, "proof_expired")
	r.exec(`UPDATE accounts SET password_hash = replace(password_hash, 'ffffffffffffffff', (SELECT key_id FROM opaque_server_keys))`)
	_, answer := m.begin("recovery-code", ownerPassword)
	wants(t, answer, http.StatusTooManyRequests, "rate_limited")
}

// afterCode runs then once a code is found right, between an action's checks and
// its write.
type afterCode struct {
	*services.TOTPService
	then func()
}

func (v afterCode) VerifyAccountCode(ctx context.Context, account models.Account, code string) error {
	if err := v.TOTPService.VerifyAccountCode(ctx, account, code); err != nil {
		return err
	}
	v.then()
	return nil
}

// The routes check a proof before the action begins. The action does not rely on
// that: the account may have changed in between, or change while it runs.
func TestAnActionChecksTheProofItself(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	m := r.member(owner)
	m.enrollTOTP()
	attachTablet(m)
	m.holdReset()
	ctx := t.Context()
	record := "x"
	confirmed := func(purpose string) *opaque.ConfirmedProof {
		t.Helper()
		step := m.begun(purpose)
		if step.next != nil {
			record = newRecord(t, step.next, step.response)
		}
		opened, err := r.server.OpenProof(opaque.Purpose(purpose), step.header(t, "", nil), unused)
		must(t, err)
		proof, err := opened.Confirm("", nil)
		must(t, err)
		return proof
	}
	stepUp := func(proof *opaque.ConfirmedProof) services.StepUp {
		return services.StepUp{SessionTokenHash: security.HashToken(m.session), Proof: proof, TOTPCode: m.code()}
	}
	ledger, device, _ := firstState("start_over")
	recoveryKey := services.PutRecoveryKeyPackageInput{
		Algorithm: "xchacha20poly1305", KDF: "bip39_seed_hkdf_sha256", MnemonicWordCount: 12, WrapNonceHex: strings.Repeat("a", 48),
		WrappedMasterKeyHex: strings.Repeat("b", 96), PhraseFingerprintHex: strings.Repeat("c", 16),
	}
	do := map[string]func(services.StepUp) error{
		"change-password": func(s services.StepUp) error {
			_, err := r.auth.ChangePasswordWithRecord(ctx, m.id, s, record)
			return err
		},
		"recovery-code": func(s services.StepUp) error {
			_, err := r.auth.RegenerateRecoveryCode(ctx, m.id, s, s.TOTPCode)
			return err
		},
		"cancel-reset": func(s services.StepUp) error {
			_, err := r.auth.CancelPendingPasswordReset(ctx, m.id, s, s.TOTPCode)
			return err
		},
		"totp-disable":   func(s services.StepUp) error { return r.totp.Disable(ctx, m.id, s) },
		"delete-account": func(s services.StepUp) error { return r.auth.DeleteAccount(ctx, m.id, s) },
		"remove-device":  func(s services.StepUp) error { return r.sync.RemoveDevice(ctx, m.id, s, "tablet-abcd1234") },
		"recovery-key": func(s services.StepUp) error {
			_, err := r.sync.PutRecoveryKeyPackage(ctx, m.id, s, recoveryKey)
			return err
		},
		"rekey": func(s services.StepUp) error {
			_, _, err := r.sync.Rekey(ctx, m.id, s, services.RekeyInput{RecoveryKey: recoveryKey, ExpectedGeneration: new(int64)})
			return err
		},
		"state-write": func(s services.StepUp) error {
			account, err := r.store.FindAccountByID(ctx, m.id)
			must(t, err)
			_, _, err = r.sync.WriteState(ctx, account, s, services.StateWriteInput{
				Operation: services.StateStartOver, Entries: ledger.Entries, Deliveries: ledger.DeliverAll(device), ExpectedGeneration: new(int64),
			})
			return err
		},
	}
	other := r.member("other@example.com")
	for name, act := range do {
		wrongPurpose, late := stepUp(confirmed("totp-enroll")), stepUp(confirmed(name))
		before := r.stored()
		if err := act(wrongPurpose); !errors.Is(err, opaque.ErrPurpose) || r.stored() != before {
			t.Errorf("%s with the proof for another action: %v", name, err)
		}
		var credential string
		must(t, r.raw.QueryRow(`SELECT password_hash FROM accounts WHERE id = ?`, m.id).Scan(&credential))
		change := func() {
			r.exec(`UPDATE accounts SET password_hash = (SELECT password_hash FROM accounts WHERE id = ?) WHERE id = ?`, other.id, m.id)
		}
		restore := func() { r.exec(`UPDATE accounts SET password_hash = ? WHERE id = ?`, credential, m.id) }
		change()
		err := act(late)
		restore()
		// A hold that the credential moved past is no hold any more.
		if (!errors.Is(err, services.ErrProofExpired) && name != "cancel-reset") || err == nil || r.stored() != before {
			t.Errorf("%s with the proof of an earlier password: %v", name, err)
		}

		// These reach the code with the bodies above.
		if !slices.Contains([]string{"change-password", "recovery-code", "delete-account", "remove-device", "recovery-key"}, name) {
			continue
		}
		during := stepUp(confirmed(name))
		r.auth.AttachTOTPChallengeIssuer(afterCode{r.totp, change})
		r.sync.AttachTOTPCodeVerifier(afterCode{r.totp, change})
		err = act(during)
		r.auth.AttachTOTPChallengeIssuer(r.totp)
		r.sync.AttachTOTPCodeVerifier(r.totp)
		restore()
		if !errors.Is(err, services.ErrProofExpired) || r.stored() != before {
			t.Errorf("%s with a password that changes meanwhile: %v", name, err)
		}
	}
	if _, err := r.auth.ChangePasswordWithRecord(ctx, m.id, stepUp(nil), "x"); !errors.Is(err, services.ErrProofMalformed) {
		t.Errorf("a record without a proof: %v", err)
	}
}

// The cancel of a held reset is the owner's one defence, so a stolen session
// that spends the account's attempts does not keep the owner from it.
func TestAStolenSessionDoesNotBlockTheCancel(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 4})
	m := r.member(owner)
	m.enrollTOTP()
	thief := *m
	m.exec(`INSERT INTO sessions (id, account_id, token_hash, created_at, last_seen_at, expires_at) SELECT 'thief', account_id, ?, created_at, last_seen_at, expires_at FROM sessions WHERE account_id = ? LIMIT 1`,
		security.HashToken("session-of-the-thief"), m.id)
	thief.session = "session-of-the-thief"
	// With nothing to cancel it would only be a second budget of guesses.
	_, answer := thief.begin("cancel-reset", "a guess")
	wants(t, answer, http.StatusNotFound, "no_pending_password_reset")
	m.holdReset()
	for range 4 {
		_, answer := thief.begin("cancel-reset", "a guess")
		wants(t, answer, http.StatusOK, "")
	}
	_, answer = thief.begin("cancel-reset", "a guess")
	wants(t, answer, http.StatusTooManyRequests, "rate_limited")
	// A password counts in the same budget.
	cancel := actions["cancel-reset"]
	wants(t, thief.call(cancel.method, cancel.path, []byte(`{"current_password":"a guess"}`), nil), http.StatusTooManyRequests, "rate_limited")
	// Those guesses count for every other action, in every session.
	_, answer = m.begin("delete-account", "a guess")
	wants(t, answer, http.StatusTooManyRequests, "rate_limited")

	wants(t, m.act(actions["cancel-reset"]), http.StatusOK, "")
	if m.count(`SELECT COUNT(*) FROM pending_password_resets`) != 0 || m.count(`SELECT COUNT(*) FROM sessions`) != 0 {
		t.Fatal("the reset is not cancelled")
	}
}

// A person shares an address with others, at home or in a mobile network. Proofs
// of theirs that do not open, with a session or without, refuse nobody the
// cancel, and neither do those of another session of the same account.
func TestTheBadProofsOfOthersDoNotBlockTheCancel(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 4})
	m, neighbour := r.member(owner), r.member("neighbour@example.com")
	m.enrollTOTP()
	m.holdReset()
	other := *m
	other.session = "another-session"
	m.exec(`INSERT INTO sessions (id, account_id, token_hash, created_at, last_seen_at, expires_at) SELECT 'other', account_id, ?, created_at, last_seen_at, expires_at FROM sessions WHERE account_id = ? LIMIT 1`,
		security.HashToken(other.session), m.id)

	cancel := actions["cancel-reset"]
	spend := func(send func() *httptest.ResponseRecorder) {
		t.Helper()
		for range 4 {
			wants(t, send(), http.StatusBadRequest, "invalid_proof")
		}
		wants(t, send(), http.StatusTooManyRequests, "rate_limited")
	}
	spend(func() *httptest.ResponseRecorder {
		return r.send("/auth/login", encode(t, map[string]string{"login": owner}), proofOf("x"))
	})
	spend(func() *httptest.ResponseRecorder {
		return neighbour.call(cancel.method, cancel.path, []byte(`{}`), proofOf("x"))
	})
	spend(func() *httptest.ResponseRecorder {
		return other.call(cancel.method, cancel.path, []byte(`{}`), proofOf("x"))
	})

	wants(t, m.act(cancel), http.StatusOK, "")
	if m.count(`SELECT COUNT(*) FROM pending_password_resets`) != 0 {
		t.Fatal("the reset is not cancelled")
	}
}

// All actions of a session share one budget, whatever its addresses. A proof
// that opens costs nothing of it.
func TestProofsThatDoNotOpenHaveABudgetPerSession(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 3})
	m := r.member(owner)
	other := m.again()
	store := actions["recovery-key"]
	for range 4 {
		wants(t, m.act(store), http.StatusOK, "")
	}

	body := encode(t, m.body(store, nil))
	unused := m.begun(store.purpose).header(t, "", body)
	for _, name := range []string{"recovery-code", "totp-enroll", "rekey"} {
		a, from := actions[name], r.from()
		wants(t, m.call(a.method, a.path, encode(t, m.body(a, nil)), func(request *http.Request) {
			proofOf("x")(request)
			from(request)
		}), http.StatusBadRequest, "invalid_proof")
	}
	marked := r.count(`SELECT COUNT(*) FROM opaque_used_tickets`)
	wants(t, m.call(store.method, store.path, body, proofOf(unused)), http.StatusTooManyRequests, "rate_limited")
	if r.count(`SELECT COUNT(*) FROM opaque_used_tickets`) != marked {
		t.Fatal("a proof was opened past the budget")
	}
	wants(t, other.act(store), http.StatusOK, "")
}

// What costs no attempt is still limited, for each session alone.
func TestASessionHasABudgetOfStarts(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	m := r.member(owner)
	other := m.again()
	for i := range 101 {
		answer := m.call(http.MethodPost, "/auth/opaque/start", []byte(`{}`), nil)
		if i < 100 {
			wants(t, answer, http.StatusBadRequest, "invalid_proof")
		} else {
			wants(t, answer, http.StatusTooManyRequests, "rate_limited")
		}
	}
	wants(t, other.act(actions["totp-enroll"]), http.StatusOK, "")
}

// What needed no password needs no proof.
func TestStateWritesThatNeedNoProof(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	m := r.member(owner)
	m.enrollTOTP()
	ledger, device, body := firstState("append")
	wants(t, m.call(http.MethodPost, "/sync/state", encode(t, body), nil), http.StatusOK, "")

	before := body["recovery_package"].(map[string]any)["body"].(string)
	replacement := func() map[string]any {
		next := ledger.Deliver(device, registry.Recovery)
		stored := unStd(t, before)
		return map[string]any{
			"operation": "append", "entries": []any{}, "deliveries": []any{}, "recovery_package": signed(next)[0],
			"package_replacement":    map[string]any{"replaces": registry.PackageHashHex(stored), "sig": ledger.Replacement(device, stored, next.Body)},
			"expected_registry_hash": ledger.Newest().HashHex(), "expected_generation": 1,
		}
	}
	next := replacement()
	wants(t, m.call(http.MethodPost, "/sync/state", encode(t, next), nil), http.StatusOK, "")
	before = next["recovery_package"].(map[string]any)["body"].(string)

	// A proof that comes with one is checked all the same.
	sent := encode(t, replacement())
	step := m.begun("state-write")
	wants(t, m.call(http.MethodPost, "/sync/state", sent, proofOf(step.header(t, "", []byte("another body")))), http.StatusUnauthorized, "invalid_current_password")
	wants(t, m.call(http.MethodPost, "/sync/state", sent, proofOf(m.begun("state-write").header(t, "", sent))), http.StatusOK, "")

	// A start-over takes one, and so does another phrase.
	phrase := registrytest.NewPhrase()
	stored := m.count(`SELECT COUNT(*) FROM device_registry_entries`)
	entry := ledger.ChangePhrase(device, phrase)
	change := map[string]any{
		"operation": "append", "deliveries": signed(ledger.DeliverAll(device)...),
		"entries":          []any{map[string]any{"body": base64.StdEncoding.EncodeToString(entry.Body), "sig": entry.Sig, "cosig": entry.Cosig}},
		"recovery_package": signed(ledger.Deliver(device, registry.Recovery))[0], "blob": blob(6, ledger.Envelope(device, 2)),
		"expected_registry_hash": registry.Entry{}.HashHex(), "expected_generation": 1,
		"expected_checksum_sha256": body["blob"].(map[string]any)["checksum_sha256"], "code": m.code(),
	}
	change["blob"].(map[string]any)["generation"] = 2
	first, err := registry.ParseEntry(ledger.Entries[0].Body)
	must(t, err)
	change["expected_registry_hash"] = first.HashHex()
	sent = encode(t, change)
	wants(t, m.call(http.MethodPost, "/sync/state", sent, nil), http.StatusUnauthorized, "invalid_current_password")
	if m.count(`SELECT COUNT(*) FROM device_registry_entries`) != stored {
		t.Fatal("another phrase without the password")
	}
	change["code"] = m.code()
	sent = encode(t, change)
	wants(t, m.call(http.MethodPost, "/sync/state", sent, proofOf(m.begun("state-write").header(t, "", sent))), http.StatusOK, "")
}

func unStd(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(text)
	must(t, err)
	return raw
}

// As at a sign-in, the mark is there before the first byte of the body.
func TestATicketIsMarkedBeforeTheBodyOfAnAction(t *testing.T) {
	for name, a := range actions {
		t.Run(name, func(t *testing.T) {
			r := newRoutes(t, routeOptions{limit: 100})
			m := r.ready(a)
			step := m.begun(a.purpose)
			body := encode(t, m.body(a, step))
			before, marked := r.count(`SELECT COUNT(*) FROM opaque_used_tickets`), -1
			m.call(a.method, a.path, body, func(request *http.Request) {
				proofOf(step.header(t, a.target, body))(request)
				sent := request.Body
				request.Body = struct {
					io.Reader
					io.Closer
				}{readerFunc(func(p []byte) (int, error) {
					if marked < 0 {
						marked = r.count(`SELECT COUNT(*) FROM opaque_used_tickets`)
					}
					return sent.Read(p)
				}), sent}
			})
			if marked != before+1 {
				t.Fatalf("%d tickets are marked at the first byte of the body, %d before", marked, before)
			}
		})
	}
}

func TestTheLogHoldsNothingOfAnAction(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	var standard bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&standard)
	defer log.SetOutput(previous)
	m := r.member(owner)
	secrets := []string{owner, ownerPassword, newPassword, m.session, m.recoveryCode}
	change := actions["change-password"]
	step := m.begun("change-password")
	body := encode(t, m.body(change, step))
	header := step.header(t, "", body)
	secrets = append(secrets, step.ke2, step.response, step.mac, b64(step.request), newRecord(t, step.next, step.response))
	secrets = append(secrets, strings.Split(header, ".")...)
	wants(t, m.call(change.method, change.path, body, proofOf(header)), http.StatusOK, "")
	wants(t, m.call(change.method, change.path, body, proofOf(header)), http.StatusConflict, "proof_used")

	entries := r.logged.String() + standard.String()
	for _, want := range []string{"sign_in_start", "operation=change-password", m.id, "proof_used"} {
		if !strings.Contains(entries, want) {
			t.Errorf("the log has no %s:\n%s", want, entries)
		}
	}
	for i, secret := range secrets {
		if strings.Contains(entries, secret) {
			t.Errorf("the log holds secret %d", i)
		}
	}
}
