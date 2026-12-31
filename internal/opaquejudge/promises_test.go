package opaquejudge

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// What SECURITY.md, openapi.yaml and docs/security/auth-policy-and-rate-limits.md
// say about the limits of the sign-in, the answers for an unknown name and the
// kinds of accounts, over the routes.

// guess is the first request of a sign-in by somebody at another address each
// time, so that only the name's budgets can end it.
func (r *routes) guess(login, device string) *httptest.ResponseRecorder {
	r.t.Helper()
	_, ke1 := ke1Of(r.t, "a guess")
	payload := map[string]string{"login": login, "purpose": "sign-in", "ke1": ke1, "server_name": serverName}
	if device != "" {
		payload["device_id"] = device
	}
	return r.send("/auth/opaque/start", encode(r.t, payload), r.from())
}

// askForRecord is guess with the first request of a registration. An empty
// element is a fresh one.
func (r *routes) askForRecord(login, element string) *httptest.ResponseRecorder {
	r.t.Helper()
	if element == "" {
		request, err := newClient(r.t, "").RegistrationInit([]byte("a guess"))
		must(r.t, err)
		element = b64(request.Serialize())
	}
	return r.send("/auth/opaque/register", encode(r.t, map[string]string{"login": login, "registration_request": element}), r.from())
}

func (r *routes) tryPassword(login, device string) *httptest.ResponseRecorder {
	r.t.Helper()
	return r.send("/auth/login", encode(r.t, map[string]string{"login": login, "password": "a guess", "device_id": device}), r.from())
}

func (r *routes) attach(accountID, device string) {
	r.t.Helper()
	r.exec(`INSERT INTO devices (account_id, device_id, device_label, created_at, last_seen_at) VALUES (?, ?, 'Phone', '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')`, accountID, device)
}

// withoutKeySet is the state of an account whose key set was deleted.
func (r *routes) withoutKeySet(accountID string) {
	r.t.Helper()
	r.exec(recordWithoutKeys+` WHERE id = ?`, accountID)
}

func (r *routes) registeredWithPassword(login string) *member {
	r.t.Helper()
	answer := r.post("/auth/register", map[string]string{"login": login, "password": ownerPassword})
	wants(r.t, answer, http.StatusCreated, "")
	got := decode(r.t, answer)
	return &member{
		routes: r, login: login, id: got["account_id"].(string),
		session: got["session_token"].(string), recoveryCode: got["recovery_code"].(string),
	}
}

func (r *routes) managed(id string) *member {
	r.t.Helper()
	now := time.Now().UTC()
	session, err := services.NewManagedBridgeService(r.store, r.auth).CreateManagedSessionExpecting(r.t.Context(), services.ManagedMintInput{AccountID: id, AuthorizedAt: &now})
	must(r.t, err)
	return &member{routes: r, login: "managed:" + id, id: session.AccountID, session: session.SessionToken}
}

// The number of guesses at one name in one window, whatever route they take and
// wherever they come from: the budget, and once more through an attached device.
func TestANameHasTheDocumentedNumberOfAttempts(t *testing.T) {
	const limit = 5
	r := newRoutes(t, routeOptions{limit: limit})
	r.registered(owner)

	attempts := func(login string) (count int) {
		t.Helper()
		ways := []func() *httptest.ResponseRecorder{
			func() *httptest.ResponseRecorder { return r.guess(login, "") },
			func() *httptest.ResponseRecorder { return r.tryPassword(login, "") },
			func() *httptest.ResponseRecorder { return r.askForRecord(login, "") },
		}
		for i := range 3 * limit {
			answer := ways[i%len(ways)]()
			if answer.Code == http.StatusTooManyRequests {
				left, err := strconv.Atoi(answer.Header().Get("Retry-After"))
				if err != nil || left < 3500 || left > 3600 {
					t.Fatalf("Retry-After: %q, the window is an hour", answer.Header().Get("Retry-After"))
				}
				continue
			}
			count++
			// The owner's own sign-ins give nobody a further attempt.
			if login == owner && count == 2 {
				wants(t, r.signIn(owner), http.StatusOK, "")
			}
		}
		return count
	}
	if got := attempts(owner); got != limit {
		t.Errorf("a name has %d attempts, want %d", got, limit)
	}
	if got := attempts("nobody@example.com"); got != limit {
		t.Errorf("a name without an account has %d attempts, want %d", got, limit)
	}
	// A device that is not attached gives none: a start is refused, and a
	// password reads as a wrong one.
	for _, login := range []string{owner, "nobody@example.com"} {
		wants(t, r.guess(login, "a-stranger"), http.StatusTooManyRequests, "rate_limited")
		wants(t, r.tryPassword(login, "a-stranger"), http.StatusUnauthorized, "invalid_credentials")
	}
}

func TestTheAttachedDevicesShareOneMoreBudget(t *testing.T) {
	const limit = 3
	r := newRoutes(t, routeOptions{limit: limit})
	accountID := r.registered(owner)
	devices := []string{"phone", "tablet", "laptop"}
	for _, device := range devices {
		r.attach(accountID, device)
	}
	r.spend(owner)
	answered := 0
	for i := range 4 * limit {
		if r.guess(owner, devices[i%len(devices)]).Code == http.StatusOK {
			answered++
		}
	}
	if answered != limit {
		t.Fatalf("%d attempts past the name's budget, want %d", answered, limit)
	}
}

// Who knows the login and an attached device can spend both budgets. The
// recovery code is the way in that they cannot close.
func TestTheRecoveryCodeGetsPastEveryBudgetAStrangerCanSpend(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 3})
	m := r.member(owner)
	r.attach(m.id, "phone")
	r.spend(owner)
	for range 3 {
		wants(t, r.guess(owner, "phone"), http.StatusOK, "")
	}
	wants(t, r.guess(owner, "phone"), http.StatusTooManyRequests, "rate_limited")
	_, answer := r.start(owner, ownerPassword, "phone")
	wants(t, answer, http.StatusTooManyRequests, "rate_limited")

	wants(t, r.post("/auth/reset-password", r.resetBody(r.resetToken(owner, m.recoveryCode), newPassword)), http.StatusOK, "")
	r.wantsPassword(owner, newPassword)
}

// The device stays attached through a reset, so the owner's phone signs in even
// when the name is spent again right after it.
func TestAfterAResetTheAttachedDeviceStillSignsIn(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 3})
	m := r.member(owner)
	r.attach(m.id, "phone")
	wants(t, r.post("/auth/reset-password", r.resetBody(r.resetToken(owner, m.recoveryCode), newPassword)), http.StatusOK, "")
	r.spend(owner)
	begun, answer := r.start(owner, newPassword, "phone")
	wants(t, answer, http.StatusOK, "")
	body := encode(t, map[string]string{"login": owner})
	proof, err := begun.proof(t, body)
	must(t, err)
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusOK, "")
}

// A stolen session can spend the attempts of the account's actions. It cannot
// keep the owner from the reset, which ends it.
func TestAResetEndsTheSessionThatSpentTheAttempts(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 3})
	m := r.member(owner)
	thief := *m
	for range 3 {
		_, answer := thief.begin("recovery-code", "a guess")
		wants(t, answer, http.StatusOK, "")
	}
	_, answer := m.begin("recovery-code", ownerPassword)
	wants(t, answer, http.StatusTooManyRequests, "rate_limited")
	wants(t, r.post("/auth/reset-password", r.resetBody(r.resetToken(owner, m.recoveryCode), newPassword)), http.StatusOK, "")
	_, answer = thief.begin("recovery-code", "a guess")
	wants(t, answer, http.StatusUnauthorized, "unauthorized")
	r.wantsPassword(owner, newPassword)
}

// The limits and the tickets live in the process; the key sets and the records
// do not.
func TestARestartVoidsTicketsAndKeepsRecords(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 4})
	m := r.member(owner)
	body := encode(t, map[string]string{"login": owner})
	used, unused := r.proven(owner, body), r.proven(owner, body)
	wants(t, r.send("/auth/login", body, proofOf(used)), http.StatusOK, "")
	step := m.begun("recovery-code")
	ticket, record := r.newRecord("new@example.com", ownerPassword)
	reset := r.resetBody(r.resetToken(owner, m.recoveryCode), newPassword)
	_, ke1 := ke1Of(t, "a guess")
	known, unknown := r.element(owner, ke1), r.element("nobody@example.com", ke1)
	r.spend(owner)
	before := r.stored()

	r.serve()
	wants(t, r.send("/auth/login", body, proofOf(unused)), http.StatusConflict, "proof_expired")
	wants(t, r.send("/auth/login", body, proofOf(used)), http.StatusConflict, "proof_expired")
	action := actions["recovery-code"]
	wants(t, m.call(action.method, action.path, body, proofOf(step.header(t, "", body))), http.StatusConflict, "proof_expired")
	wants(t, r.post("/auth/register", map[string]string{"login": "new@example.com", "ticket": ticket, "registration_record": record}), http.StatusConflict, "proof_expired")
	wants(t, r.post("/auth/reset-password", reset), http.StatusConflict, "proof_expired")
	if r.stored() != before {
		t.Fatal("a ticket of the process before changed something")
	}

	if !bytes.Equal(known, r.element(owner, ke1)) || !bytes.Equal(unknown, r.element("nobody@example.com", ke1)) {
		t.Error("a restart changes what the server answers with")
	}
	// element took one of the attempts of the new process.
	for range 3 {
		wants(t, r.guess(owner, ""), http.StatusOK, "")
	}
	wants(t, r.guess(owner, ""), http.StatusTooManyRequests, "rate_limited")
	// The reset token is stored, so only its ticket has to be asked for again.
	wants(t, r.post("/auth/reset-password", r.resetBody(reset["reset_token"], newPassword)), http.StatusOK, "")
}

// element is the evaluated element in the answer to a start, all of it that is
// not random.
func (r *routes) element(login, ke1 string) []byte {
	r.t.Helper()
	answer := r.send("/auth/opaque/start", encode(r.t, map[string]string{"login": login, "purpose": "sign-in", "ke1": ke1, "server_name": serverName}), r.from())
	wants(r.t, answer, http.StatusOK, "")
	return unb64(r.t, decode(r.t, answer)["ke2"].(string))[:33]
}

// The answers for a name depend on the name alone, so an account that is
// deleted and registered again has the attempts that its name had left.
func TestADeletedNameKeepsTheAttemptsItSpent(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 4})
	m := r.member(owner)
	for range 2 {
		wants(t, r.guess(owner, ""), http.StatusOK, "")
	}
	wants(t, m.act(actions["delete-account"]), http.StatusOK, "")
	wants(t, r.register(owner, ownerPassword), http.StatusCreated, "")
	for range 2 {
		wants(t, r.guess(owner, ""), http.StatusOK, "")
	}
	wants(t, r.guess(owner, ""), http.StatusTooManyRequests, "rate_limited")
}

// These four refusals tell nothing about a password.
func TestARefusedStartWithASessionCostsNoAttempt(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 2, allowedHosts: []string{"example.com", serverName}})
	m := r.member(owner)
	_, ke1 := ke1To(t, "recovery-code", serverName, ownerPassword)
	refused := func(purpose, name string, status int, key string) {
		t.Helper()
		body := encode(t, map[string]string{"purpose": purpose, "ke1": ke1, "server_name": name})
		for range 3 {
			wants(t, m.call(http.MethodPost, "/auth/opaque/start", body, nil), status, key)
		}
	}
	refused("recovery-code", "another.example", http.StatusForbidden, "server_name_not_allowed")
	refused("cancel-reset", serverName, http.StatusNotFound, "no_pending_password_reset")
	var credential string
	must(t, r.raw.QueryRow(`SELECT password_hash FROM accounts`).Scan(&credential))
	r.withoutKeySet(m.id)
	refused("recovery-code", serverName, http.StatusConflict, "password_reset_required")
	r.exec(`UPDATE accounts SET mode = 'managed'`)
	refused("recovery-code", serverName, http.StatusForbidden, "managed_account_step_up")
	r.exec(`UPDATE accounts SET mode = 'self_hosted', password_hash = ?`, credential)

	for range 2 {
		_, answer := m.begin("recovery-code", "a guess")
		wants(t, answer, http.StatusOK, "")
	}
	_, answer := m.begin("recovery-code", "a guess")
	wants(t, answer, http.StatusTooManyRequests, "rate_limited")
}

// shapeOf is what a stranger sees of an answer: the status, the headers and the
// length of each field, and an error whole.
func shapeOf(t *testing.T, answer *httptest.ResponseRecorder) string {
	t.Helper()
	fields := map[string]any{}
	for key, value := range decode(t, answer) {
		if fields[key] = value; key != "error" {
			fields[key] = len(fmt.Sprint(value))
		}
	}
	headers := maps.Clone(answer.Header())
	if len(headers["Retry-After"]) == 1 {
		headers["Retry-After"] = []string{"some"} // It counts seconds.
	}
	return fmt.Sprint(answer.Code, fields, headers)
}

// Every route that takes a name and no session, one request after the other
// until the budget of the name ends it. Only a finished registration is left
// out: it answers registration_failed for a taken name.
func TestNoRouteTellsAnUnknownNameFromAKnownOne(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 5})
	record := r.member(owner)
	r.attach(record.id, "phone")
	r.registeredWithPassword(bcryptOwner)
	r.withoutKeySet(r.registered("gone@example.com"))
	second := r.member("second@example.com")
	second.enrollTOTP()
	held := r.member("held@example.com")
	held.enrollTOTP()
	held.hold()
	r.managed("managed-one")

	seen := func(login string) (shapes []string) {
		note := func(answer *httptest.ResponseRecorder) { shapes = append(shapes, shapeOf(t, answer)) }
		first := r.guess(login, "")
		note(first)
		note(r.askForRecord(login, ""))
		note(r.tryPassword(login, ""))
		note(r.send("/auth/forgot-password", encode(t, map[string]string{"login": login, "recovery_code": "OVUM-AAAA-BBBB-CCCC"}), r.from()))
		// A made-up proof under a real ticket.
		ticket := decode(t, first)["ticket"].(string)
		note(r.send("/auth/login", encode(t, map[string]string{"login": login}), func(request *http.Request) {
			proofOf(ticket + "." + b64(random(32)) + "." + b64(random(32)))(request)
			r.from()(request)
		}))
		for range 5 {
			note(r.guess(login, ""))
		}
		note(r.askForRecord(login, ""))
		note(r.tryPassword(login, ""))
		note(r.guess(login, "made-up-device"))
		note(r.tryPassword(login, "made-up-device"))
		return shapes
	}
	compare := func(want []string, logins ...string) {
		t.Helper()
		for _, login := range logins {
			for i, got := range seen(login) {
				if got != want[i] {
					t.Errorf("%s, request %d: got %s, want %s", login, i, got, want[i])
				}
			}
		}
	}
	want := seen("nobody@example.com")
	if want[0][:3] != "200" || want[4][:3] != "401" || want[10][:3] != "429" {
		t.Fatalf("got %v", want)
	}
	compare(want, owner, bcryptOwner, "gone@example.com", second.login, held.login)
	// A reserved name is refused at the registration, whether it is in use or not.
	compare(seen("managed:managed-two"), "managed:managed-one")
}

// After replace-sign-in-keys unknown names answer with the newest key set. A
// record from before is the one exception, and only until its password changes.
func TestOnlyARecordUnderAnOlderKeySetAnswersWithIt(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	older := r.member(owner)
	r.registeredWithPassword(bcryptOwner)
	r.withoutKeySet(r.registered("gone@example.com"))
	r.managed("managed-one")
	other := r.member("other@example.com")
	names := []string{"nobody@example.com", bcryptOwner, "gone@example.com", owner, other.login, "new@example.com"}

	_, ke1 := ke1Of(t, "a guess")
	request := b64(unb64(t, ke1)[:33])
	// A record is always made under the newest key set.
	underNewest := func(login string) bool {
		t.Helper()
		answer := r.askForRecord(login, request)
		wants(t, answer, http.StatusOK, "")
		return bytes.Equal(r.element(login, ke1), unb64(t, decode(t, answer)["registration_response"].(string))[:33])
	}
	for _, name := range names {
		if !underNewest(name) {
			t.Errorf("%s: another key set with only one stored", name)
		}
	}
	before := r.element("nobody@example.com", ke1)

	_, err := services.ReplaceSignInKeys(t.Context(), r.store, r.fieldKey, nil, true, false)
	must(t, err)
	r.serve()
	r.registered("new@example.com")
	for _, name := range names {
		if want := name != owner && name != other.login; underNewest(name) != want {
			t.Errorf("%s answers under the newest key set: %v, want %v", name, !want, want)
		}
	}
	if bytes.Equal(before, r.element("nobody@example.com", ke1)) {
		t.Error("an unknown name answers with the older key set")
	}
	if got, want := shapeOf(t, r.guess(owner, "")), shapeOf(t, r.guess("nobody@example.com", "")); got != want {
		t.Errorf("an older record reads %s, an unknown name %s", got, want)
	}
	r.wantsPassword(owner, ownerPassword)

	wants(t, older.act(actions["change-password"]), http.StatusOK, "")
	wants(t, r.post("/auth/reset-password", r.resetBody(r.resetToken(other.login, other.recoveryCode), newPassword)), http.StatusOK, "")
	for _, name := range []string{owner, other.login} {
		if !underNewest(name) {
			t.Errorf("%s: the new password is under the older key set", name)
		}
	}
}

// A printed key set or proof holds its keys as numbers, which is no form that a
// request carries.
func TestTheLogHoldsNoKeyInAnyForm(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	var standard bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&standard)
	defer log.SetOutput(previous)

	r.serve()
	m := r.member(owner)
	r.wantsPassword(owner, ownerPassword)
	step := m.begun("recovery-code")
	body := []byte(`{}`)
	proof, sessionKey, err := step.proofTo(t, step.purpose, "", body)
	must(t, err)
	wants(t, m.call(http.MethodPost, "/auth/recovery-code/regenerate", body, proofOf(proof)), http.StatusOK, "")

	var record string
	must(t, r.raw.QueryRow(`SELECT password_hash FROM accounts`).Scan(&record))
	secrets := map[string][]byte{"the field key": r.fieldKey, "the session key": sessionKey, "the record": []byte(record)}
	keys, err := services.OpenSignInKeys(t.Context(), r.store, r.fieldKey, nil)
	must(t, err)
	for _, set := range keys.Sets {
		secrets["the seed"], secrets["the private key"] = set.OPRFSeed, set.PrivateKey
	}
	entries := r.logged.String() + standard.String()
	for name, secret := range secrets {
		numbers := strings.Trim(fmt.Sprintf("%d", secret), "[]")
		for _, form := range []string{string(secret), hex.EncodeToString(secret), b64(secret), numbers, strings.ReplaceAll(numbers, " ", ", ")} {
			if strings.Contains(strings.ToLower(entries), strings.ToLower(form)) {
				t.Errorf("the log holds %s", name)
			}
		}
	}
}

// Every kind of account at every request that takes a password or a proof of
// it, with the right password and with somebody else's good proof. The accounts
// have no second factor and no held reset.
func TestEachKindOfAccountOnEachRoute(t *testing.T) {
	const (
		expired = "409 proof_expired"
		proof   = "409 password_proof_required"
		reset   = "409 password_reset_required"
		stepUp  = "403 managed_account_step_up"
		bridge  = "403 managed_account_delete_via_bridge"
	)
	begun := map[string]string{"cancel-reset": "404 no_pending_password_reset"}
	// Without a second factor the removal of a device asks for no password.
	acted := map[string]string{"cancel-reset": "404 no_pending_password_reset", "totp-disable": "409 totp_not_enabled", "remove-device": "200"}
	// A managed account has no password: its session stores a first package and
	// a backup without one, and does nothing that needs one.
	managed := maps.Clone(acted)
	maps.Copy(managed, map[string]string{"recovery-key": "200", "rekey": "200", "state-write": stepUp, "delete-account": bridge})
	kinds := map[string]struct {
		make                      func(r *routes, name string) *member
		login                     int
		begin, password, stranger string
		begun, acted, refused     map[string]string
	}{
		"password": {
			make:  (*routes).registeredWithPassword,
			login: http.StatusOK, begin: reset, password: "200", stranger: expired, acted: acted,
		},
		"record": {
			make:  (*routes).member,
			login: http.StatusUnauthorized, begin: "200", password: proof, stranger: expired, begun: begun, acted: acted,
		},
		"record without its key set": {
			make: func(r *routes, name string) *member {
				m := r.member(name)
				r.withoutKeySet(m.id)
				return m
			},
			login: http.StatusUnauthorized, begin: reset, password: proof, stranger: expired, acted: acted,
		},
		"managed": {
			make:  (*routes).managed,
			login: http.StatusUnauthorized, begin: stepUp, password: "401 invalid_current_password", stranger: expired,
			acted: managed, refused: map[string]string{"delete-account": bridge},
		},
	}
	for name, kind := range kinds {
		t.Run(name, func(t *testing.T) {
			r := newRoutes(t, routeOptions{limit: 100})
			other := r.member("other@example.com")
			other.enrollTOTP()
			other.holdReset()

			for i, purpose := range slices.Sorted(maps.Keys(actions)) {
				a := actions[purpose]
				m := kind.make(r, "account-"+purpose)
				if i == 0 {
					wants(t, r.send("/auth/login", encode(t, map[string]string{"login": m.login, "password": ownerPassword}), r.from()), kind.login, "")
					wants(t, r.guess(m.login, ""), http.StatusOK, "")
				}
				if purpose == "remove-device" {
					a.prepare(m)
				}
				check := func(what string, answer *httptest.ResponseRecorder, usual string, others map[string]string) {
					t.Helper()
					want, ok := others[purpose]
					if !ok {
						want = usual
					}
					if got := outcome(t, answer); got != want {
						t.Errorf("%s, %s: %s, want %s", purpose, what, got, want)
					}
				}

				before := r.stored()
				_, answer := m.begin(purpose, ownerPassword)
				check("a start", answer, kind.begin, kind.begun)
				step := other.begun(purpose)
				payload := m.body(a, step)
				body := encode(t, payload)
				answer = m.call(a.method, a.path, body, proofOf(step.header(t, a.target, body)))
				check("a stranger's proof", answer, kind.stranger, kind.refused)
				if r.stored() != before {
					t.Errorf("%s: a stranger's proof changed something", purpose)
				}

				delete(payload, "registration_record")
				payload["current_password"] = ownerPassword
				if purpose == "change-password" {
					payload["new_password"] = newPassword
				}
				answer = m.call(a.method, a.path, encode(t, payload), nil)
				check("the password", answer, kind.password, kind.acted)
				if done := r.stored() != before; done != (answer.Code == http.StatusOK) {
					t.Errorf("%s: answered %d, changed: %v", purpose, answer.Code, done)
				}
			}
		})
	}
}

// outcome is the status and, for a refusal, its key.
func outcome(t *testing.T, answer *httptest.ResponseRecorder) string {
	t.Helper()
	if key, ok := decode(t, answer)["error"]; ok {
		return fmt.Sprint(answer.Code, " ", key)
	}
	return fmt.Sprint(answer.Code)
}
