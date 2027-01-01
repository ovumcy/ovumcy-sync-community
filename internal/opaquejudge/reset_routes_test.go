package opaquejudge

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// The reset with the recovery code that stores a registration record.

func (r *routes) resetToken(login, recoveryCode string) string {
	r.t.Helper()
	answer := r.post("/auth/forgot-password", map[string]string{"login": login, "recovery_code": recoveryCode})
	wants(r.t, answer, http.StatusOK, "")
	return decode(r.t, answer)["reset_token"].(string)
}

// resetBody is the second request of a reset to password.
func (r *routes) resetBody(token, password string) map[string]string {
	r.t.Helper()
	client := newClient(r.t, "")
	request, err := client.RegistrationInit([]byte(password))
	must(r.t, err)
	answer := r.post("/auth/opaque/register", map[string]string{"reset_token": token, "registration_request": b64(request.Serialize())})
	wants(r.t, answer, http.StatusOK, "")
	got := decode(r.t, answer)
	return map[string]string{
		"reset_token": token, "ticket": got["ticket"].(string),
		"registration_record": newRecord(r.t, client, got["registration_response"].(string)),
	}
}

// signsIn tells whether password is right for the server's answer to a start,
// and what the server says to the proof.
func (r *routes) signsIn(login, password string) (right bool, status int) {
	r.t.Helper()
	begun, answer := r.start(login, password, "")
	wants(r.t, answer, http.StatusOK, "")
	body := encode(r.t, map[string]string{"login": login})
	proof, err := begun.proof(r.t, body)
	if err != nil {
		return false, 0
	}
	return true, r.send("/auth/login", body, proofOf(proof)).Code
}

func (r *routes) wantsPassword(login, password string) {
	r.t.Helper()
	if right, status := r.signsIn(login, password); !right || status != http.StatusOK {
		r.t.Fatalf("the password does not sign in: right %v, status %d", right, status)
	}
}

func (r *routes) wantsNoPassword(login, password string) {
	r.t.Helper()
	if right, _ := r.signsIn(login, password); right {
		r.t.Fatal("a password that is not the account's gets past the server's answer")
	}
}

func TestAResetStoresTheRecord(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	m := r.member(owner)
	answer := r.post("/auth/register", map[string]string{"login": bcryptOwner, "password": ownerPassword})
	wants(t, answer, http.StatusCreated, "")
	older := decode(t, answer)

	for login, recoveryCode := range map[string]string{owner: m.recoveryCode, bcryptOwner: older["recovery_code"].(string)} {
		body := r.resetBody(r.resetToken(login, recoveryCode), newPassword)
		answer := r.post("/auth/reset-password", body)
		wants(t, answer, http.StatusOK, "")
		got := decode(t, answer)
		if got["reset_state"] != "completed" || got["recovery_code"] == "" || got["recovery_code"] == recoveryCode {
			t.Fatalf("got %v", got)
		}
		r.wantsPassword(login, newPassword)
		r.wantsNoPassword(login, ownerPassword)
		wants(t, r.post("/auth/login", map[string]string{"login": login, "password": ownerPassword}), http.StatusUnauthorized, "invalid_credentials")
		wants(t, r.post("/auth/reset-password", body), http.StatusUnauthorized, "invalid_reset_token")
		wants(t, r.post("/auth/forgot-password", map[string]string{"login": login, "recovery_code": recoveryCode}), http.StatusUnauthorized, "invalid_recovery_credentials")
		r.resetToken(login, got["recovery_code"].(string))
	}
	wants(t, m.call(http.MethodGet, "/account/pending-reset", nil, nil), http.StatusUnauthorized, "")
	if r.count(`SELECT COUNT(*) FROM accounts WHERE password_hash LIKE 'opaque1$%'`) != 2 {
		t.Fatal("a reset stored no record")
	}
}

// A server that takes no new accounts still resets the ones it has.
func TestAClosedServerStillResets(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100, registrationOff: true})
	created, err := r.auth.Register(t.Context(), bcryptOwner, ownerPassword)
	must(t, err)
	wants(t, r.post("/auth/reset-password", r.resetBody(r.resetToken(bcryptOwner, created.RecoveryCode), newPassword)), http.StatusOK, "")
	r.wantsPassword(bcryptOwner, newPassword)
}

func TestAResetWithACodeKeepsTheSecondFactor(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	m := r.member(owner)
	m.enrollTOTP()
	body := r.resetBody(r.resetToken(owner, m.recoveryCode), newPassword)
	before := r.stored()

	// A bad record is refused before the code is used.
	broken := maps.Clone(body)
	broken["registration_record"], broken["code"] = "AAAA", m.code()
	wants(t, r.post("/auth/reset-password", broken), http.StatusBadRequest, "invalid_registration_input")
	if r.count(`SELECT totp_last_used_step FROM accounts`) != 0 {
		t.Fatal("a refused record used up the code")
	}
	body["code"] = "000000"
	if m.code() == body["code"] {
		body["code"] = "000001"
	}
	wants(t, r.post("/auth/reset-password", body), http.StatusUnauthorized, "totp_invalid_code")
	if r.stored() != before {
		t.Fatal("a refused reset changed something")
	}

	body["code"] = m.code()
	answer := r.post("/auth/reset-password", body)
	wants(t, answer, http.StatusOK, "")
	if got := decode(t, answer); got["reset_state"] != "completed" {
		t.Fatalf("got %v", got)
	}
	r.wantsPassword(owner, newPassword)
	if r.count(`SELECT totp_enabled FROM accounts`) != 1 {
		t.Fatal("the reset removed the second factor")
	}
}

// hold holds a reset to newPassword and returns the recovery code that comes
// into force with it.
func (m *member) hold() string {
	m.t.Helper()
	answer := m.post("/auth/reset-password", m.resetBody(m.resetToken(m.login, m.recoveryCode), newPassword))
	wants(m.t, answer, http.StatusOK, "")
	got := decode(m.t, answer)
	if got["reset_state"] != "pending" {
		m.t.Fatalf("got %v", got)
	}
	return got["recovery_code"].(string)
}

func (m *member) due() {
	m.t.Helper()
	m.exec(`UPDATE pending_password_resets SET effective_at = ? WHERE account_id = ?`, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano), m.id)
}

func TestAHeldResetAppliesTheRecord(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	m := r.member(owner)
	m.enrollTOTP()
	recoveryCode := m.hold()

	// While it is held nothing changes, and a start answers for the present
	// password.
	r.wantsNoPassword(owner, newPassword)
	if right, _ := r.signsIn(owner, ownerPassword); !right {
		t.Fatal("the present password fails while a reset is held")
	}
	early, answer := r.start(owner, ownerPassword, "")
	wants(t, answer, http.StatusOK, "")

	m.due()
	held := r.stored()
	r.wantsNoPassword(owner, ownerPassword)
	if r.stored() != held {
		t.Fatal("a start without a proof applied the reset")
	}

	// A proof from before the due time is of a password that is no more.
	body := encode(t, map[string]string{"login": owner})
	proof, err := early.proof(t, body)
	must(t, err)
	late, answer := r.start(owner, newPassword, "")
	wants(t, answer, http.StatusOK, "")
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusConflict, "proof_expired")
	if r.count(`SELECT COUNT(*) FROM pending_password_resets`)+r.count(`SELECT COUNT(*) FROM sessions`)+r.count(`SELECT totp_enabled FROM accounts`) != 0 {
		t.Fatal("the due reset was not applied")
	}
	// The start for the held password holds for the applied one.
	proof, err = late.proof(t, body)
	must(t, err)
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusOK, "")
	r.wantsNoPassword(owner, ownerPassword)
	r.resetToken(owner, recoveryCode)
}

func TestADueResetIsAppliedByItsFirstSignIn(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	m := r.member(owner)
	m.enrollTOTP()
	m.hold()
	m.due()
	r.wantsPassword(owner, newPassword)
}

// A hold that the account has moved past counts no more at a start either.
func TestAStartIgnoresAResetThatFellAway(t *testing.T) {
	for name, change := range map[string]string{
		"another recovery code": `UPDATE accounts SET recovery_code_hash = 'another'`,
		"no second factor":      `UPDATE accounts SET totp_enabled = 0`,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRoutes(t, routeOptions{limit: 100})
			m := r.member(owner)
			m.enrollTOTP()
			m.hold()
			m.due()
			r.exec(change)
			r.wantsNoPassword(owner, newPassword)
			if right, _ := r.signsIn(owner, ownerPassword); !right {
				t.Fatal("the present password fails")
			}
		})
	}
}

func TestMalformedResetsWithARecord(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 200})
	m, other := r.member(owner), r.member("other@example.com")
	earlier := r.resetBody(r.resetToken(owner, m.recoveryCode), newPassword)
	token := r.resetToken(owner, m.recoveryCode)
	good := r.resetBody(token, newPassword)
	registration, _ := r.newRecord(owner, newPassword)
	foreign := r.resetBody(r.resetToken(other.login, other.recoveryCode), newPassword)
	before := r.stored()

	for name, test := range map[string]struct {
		field, value string
		status       int
		key          string
	}{
		"beside a password":              {"new_password", newPassword, 400, "invalid_registration_input"},
		"no ticket":                      {"ticket", "", 400, "invalid_registration_input"},
		"no record":                      {"registration_record", "", 400, "invalid_registration_input"},
		"a short record":                 {"registration_record", "AAAA", 400, "invalid_registration_input"},
		"no token":                       {"reset_token", "", 401, "invalid_reset_token"},
		"an unknown token":               {"reset_token", "x", 401, "invalid_reset_token"},
		"the ticket of an earlier token": {"ticket", earlier["ticket"], 409, "proof_expired"},
		"the token of another account":   {"reset_token", foreign["reset_token"], 409, "proof_expired"},
		"the ticket of a registration":   {"ticket", registration, 409, "proof_expired"},
		"the ticket of another account":  {"ticket", foreign["ticket"], 409, "proof_expired"},
		"a ticket that is none":          {"ticket", strings.Repeat("A", 40), 400, "invalid_registration_input"},
		"an unknown field":               {"record", "x", 400, "invalid_json"},
	} {
		payload := maps.Clone(good)
		payload[test.field] = test.value
		answer := r.post("/auth/reset-password", payload)
		if answer.Code != test.status || decode(t, answer)["error"] != test.key || r.stored() != before {
			t.Errorf("%s: %d %s", name, answer.Code, answer.Body)
		}
	}
	// The ticket of a reset registers nobody.
	wants(t, r.post("/auth/register", map[string]string{
		"login": "new@example.com", "ticket": good["ticket"], "registration_record": good["registration_record"],
	}), http.StatusConflict, "proof_expired")

	request := good["registration_record"][:44]
	for name, test := range map[string]struct {
		payload map[string]string
		status  int
		key     string
	}{
		"beside a name":    {map[string]string{"login": owner, "reset_token": token, "registration_request": request}, 400, "invalid_registration_input"},
		"an unknown token": {map[string]string{"reset_token": "x", "registration_request": request}, 401, "invalid_reset_token"},
		"a short request":  {map[string]string{"reset_token": token, "registration_request": "AAAA"}, 400, "invalid_registration_input"},
	} {
		answer := r.post("/auth/opaque/register", test.payload)
		if answer.Code != test.status || decode(t, answer)["error"] != test.key {
			t.Errorf("%s: %d %s", name, answer.Code, answer.Body)
		}
	}

	r.exec(`UPDATE password_reset_tokens SET expires_at = '2020-01-01T00:00:00Z'`)
	wants(t, r.post("/auth/reset-password", good), http.StatusUnauthorized, "invalid_reset_token")
	wants(t, r.post("/auth/opaque/register", map[string]string{"reset_token": token, "registration_request": request}), http.StatusUnauthorized, "invalid_reset_token")
}

// from is another address on every call.
func (r *routes) from() func(*http.Request) {
	r.addresses++
	address := fmt.Sprintf("198.51.100.%d:1", r.addresses)
	return func(request *http.Request) { request.RemoteAddr = address }
}

// spend uses up the sign-in budget of login, as anybody can who knows it.
func (r *routes) spend(login string) {
	r.t.Helper()
	_, ke1 := ke1Of(r.t, "a guess")
	start := encode(r.t, map[string]string{"login": login, "purpose": "sign-in", "ke1": ke1, "server_name": serverName})
	for range 10 {
		if r.send("/auth/opaque/start", start, r.from()).Code == http.StatusTooManyRequests {
			return
		}
	}
	r.t.Fatal("the budget of the name does not end")
}

// A stranger who knows the login spends its budget before every step of the
// owner.
func TestAStrangerKeepsNobodyFromAReset(t *testing.T) {
	for state, stored := range map[string]string{
		"completed": `SELECT COUNT(*) FROM accounts WHERE password_hash <> ?`,
		"pending":   `SELECT COUNT(*) FROM pending_password_resets WHERE new_password_hash <> ?`,
	} {
		t.Run(state, func(t *testing.T) {
			r := newRoutes(t, routeOptions{limit: 3})
			m := r.member(owner)
			if state == "pending" {
				m.enrollTOTP()
			}
			var before string
			must(t, r.raw.QueryRow(`SELECT password_hash FROM accounts`).Scan(&before))
			r.spend(owner)
			token := r.resetToken(owner, m.recoveryCode)
			r.spend(owner)
			body := r.resetBody(token, newPassword)
			r.spend(owner)
			answer := r.post("/auth/reset-password", body)
			wants(t, answer, http.StatusOK, "")
			if got := decode(t, answer)["reset_state"]; got != state || r.count(stored, before) != 1 {
				t.Fatalf("the new record is not stored: %v", got)
			}
			delete(body, "ticket")
			delete(body, "registration_record")
			body["registration_request"] = b64(random(33))
			wants(t, r.send("/auth/opaque/register", encode(t, body), r.from()), http.StatusUnauthorized, "invalid_reset_token")
		})
	}
}

// askForReset sends a guess as the request for the record of a reset.
func (r *routes) askForReset(token string, from func(*http.Request)) *httptest.ResponseRecorder {
	r.t.Helper()
	request, err := newClient(r.t, "").RegistrationInit([]byte("a guess"))
	must(r.t, err)
	return r.send("/auth/opaque/register", encode(r.t, map[string]string{"reset_token": token, "registration_request": b64(request.Serialize())}), from)
}

// The resets of an account have a budget of the size of the name's, whatever the
// address and the token. A spent budget of the name does not touch it, and a
// dead token does not get to it.
func TestTheResetsOfAnAccountHaveABudgetOfTheirOwn(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 2})
	created, err := r.auth.Register(t.Context(), bcryptOwner, ownerPassword)
	must(t, err)

	first := r.resetToken(bcryptOwner, created.RecoveryCode)
	r.spend(bcryptOwner)
	for range 3 {
		wants(t, r.askForReset("made up", r.from()), http.StatusUnauthorized, "invalid_reset_token")
	}
	// One address has its own limit, which the token does not get around.
	home := r.from()
	wants(t, r.askForReset("made up", home), http.StatusUnauthorized, "invalid_reset_token")
	wants(t, r.askForReset("made up", home), http.StatusUnauthorized, "invalid_reset_token")
	wants(t, r.askForReset(first, home), http.StatusTooManyRequests, "rate_limited")

	wants(t, r.askForReset(first, r.from()), http.StatusOK, "")
	wants(t, r.askForReset(first, r.from()), http.StatusOK, "")
	answer := r.askForReset(first, r.from())
	wants(t, answer, http.StatusTooManyRequests, "rate_limited")
	if answer.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}

	// A new token replaces the first one and goes on with its budget.
	second := r.resetToken(bcryptOwner, created.RecoveryCode)
	r.spend(bcryptOwner)
	wants(t, r.askForReset(first, r.from()), http.StatusUnauthorized, "invalid_reset_token")
	wants(t, r.askForReset(second, r.from()), http.StatusTooManyRequests, "rate_limited")

	r.exec(`UPDATE password_reset_tokens SET expires_at = '2020-01-01T00:00:00Z'`)
	wants(t, r.askForReset(second, r.from()), http.StatusUnauthorized, "invalid_reset_token")
}

// The answer to a request for a record tests a guess at the present password,
// with a reset token too. A reset shows that somebody has the recovery code, not
// that the guess was right, so it gives no attempt back to either budget.
func TestNoResetGivesAGuessBack(t *testing.T) {
	for _, state := range []string{"completed", "pending"} {
		t.Run(state, func(t *testing.T) {
			r := newRoutes(t, routeOptions{limit: 3})
			m := r.member(owner)
			if state == "pending" {
				m.enrollTOTP()
			}
			guessTwiceAndReset := func(token string) {
				t.Helper()
				wants(t, r.askForReset(token, r.from()), http.StatusOK, "")
				wants(t, r.askForReset(token, r.from()), http.StatusOK, "")
				answer := r.post("/auth/reset-password", r.resetBody(token, newPassword))
				wants(t, answer, http.StatusOK, "")
				got := decode(t, answer)
				if got["reset_state"] != state {
					t.Fatalf("got %v", got)
				}
				if state == "completed" {
					m.recoveryCode = got["recovery_code"].(string)
				}
			}

			// The first reset spends the budget of the resets, the second the name's.
			guessTwiceAndReset(r.resetToken(owner, m.recoveryCode))
			guessTwiceAndReset(r.resetToken(owner, m.recoveryCode))
			wants(t, r.guess(owner, ""), http.StatusTooManyRequests, "rate_limited")
			token := r.resetToken(owner, m.recoveryCode)
			wants(t, r.askForReset(token, r.from()), http.StatusTooManyRequests, "rate_limited")
		})
	}
}

// A reset to a plain password asks for no record, so it draws on neither budget.
// With a code of the second factor it is complete at once and ends a held one,
// for an account with a record too.
func TestAResetToAPlainPasswordWithACodeNeedsNoBudget(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 3})
	m := r.member(owner)
	m.enrollTOTP()
	m.holdReset()

	token := r.resetToken(owner, m.recoveryCode)
	for range 3 {
		wants(t, r.askForReset(token, r.from()), http.StatusOK, "")
	}
	r.spend(owner)
	token = r.resetToken(owner, m.recoveryCode)
	wants(t, r.askForReset(token, r.from()), http.StatusTooManyRequests, "rate_limited")
	wants(t, r.guess(owner, ""), http.StatusTooManyRequests, "rate_limited")

	answer := r.send("/auth/reset-password", encode(t, map[string]string{"reset_token": token, "new_password": newPassword, "code": m.code()}), r.from())
	wants(t, answer, http.StatusOK, "")
	if got := decode(t, answer); got["reset_state"] != "completed" {
		t.Fatalf("got %v", got)
	}
	if r.count(`SELECT COUNT(*) FROM pending_password_resets`) != 0 {
		t.Error("a reset is still held")
	}
	if r.count(`SELECT COUNT(*) FROM accounts WHERE totp_enabled = 1 AND password_hash LIKE '$2%'`) != 1 {
		t.Error("the account has no bcrypt hash, or no second factor")
	}
}

// afterResetCode is afterCode for the code of a reset.
type afterResetCode struct {
	*services.TOTPService
	then func()
}

func (v afterResetCode) VerifyAccountCodeForReset(ctx context.Context, account models.Account, code string) error {
	if err := v.TOTPService.VerifyAccountCodeForReset(ctx, account, code); err != nil {
		return err
	}
	v.then()
	return nil
}

// The keys are replaced under the running server: nobody could sign in with the
// record, so the reset changes nothing and its token stays good.
func TestAResetStoresNoRecordWithoutItsKeySet(t *testing.T) {
	for _, how := range []string{"at once", "with a code", "held"} {
		t.Run(how, func(t *testing.T) {
			r := newRoutes(t, routeOptions{limit: 100})
			m := r.member(owner)
			if how != "at once" {
				m.enrollTOTP()
			}
			token := r.resetToken(owner, m.recoveryCode)
			body := r.resetBody(token, newPassword)
			if how == "with a code" {
				body["code"] = m.code()
			}
			before := r.stored()
			r.exec(`UPDATE opaque_server_keys SET key_id = key_id || 'x'`)
			wants(t, r.post("/auth/reset-password", body), http.StatusInternalServerError, "internal_error")
			r.exec(`UPDATE opaque_server_keys SET key_id = substr(key_id, 1, length(key_id) - 1)`)
			if r.stored() != before {
				t.Fatal("a record was stored without its key set")
			}
			if how == "with a code" {
				body["code"] = m.code()
			}
			wants(t, r.post("/auth/reset-password", body), http.StatusOK, "")
		})
	}
}

// The keys are replaced while a reset is held. It takes effect all the same: the
// recovery code that came with it is the owner's way back.
func TestAHeldRecordWithoutItsKeySetLeavesTheRecoveryCode(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	m := r.member(owner)
	m.enrollTOTP()
	r.exec(recordWithoutKeys)
	m.hold()
	// Until it is due the second factor is on, so another reset is held as well.
	recoveryCode := m.hold()
	r.exec(heldRecordWithoutKeys)
	m.due()
	r.wantsNoPassword(owner, newPassword)

	// The reset that took effect turned the second factor off, as every held one
	// does, and without it a reset is not held.
	answer := r.post("/auth/reset-password", r.resetBody(r.resetToken(owner, recoveryCode), ownerPassword))
	wants(t, answer, http.StatusOK, "")
	reset := decode(t, answer)
	if reset["reset_state"] != "completed" {
		t.Fatalf("got %v", reset)
	}

	// With a second factor again the next one waits the whole time again.
	m.recoveryCode = reset["recovery_code"].(string)
	m = m.again()
	m.enrollTOTP()
	m.hold()
	if r.count(`SELECT COUNT(*) FROM pending_password_resets WHERE julianday(effective_at) - julianday('now') BETWEEN 1.99 AND 2`) != 1 {
		t.Fatal("the reset is not held for 48 hours")
	}
	r.wantsPassword(owner, ownerPassword)
}

const (
	recordWithoutKeys     = `UPDATE accounts SET password_hash = replace(password_hash, substr(password_hash, 9, 16), 'ffffffffffffffff')`
	heldRecordWithoutKeys = `UPDATE pending_password_resets SET new_password_hash = replace(new_password_hash, substr(new_password_hash, 9, 16), 'ffffffffffffffff')`
)

// Nobody can tell from the answers or from the limits that a reset is due, or
// that it has just been applied.
func TestAHeldRecordWithoutItsKeySetAnswersLikeAnUnknownName(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 3})
	m := r.member(owner)
	m.enrollTOTP()
	r.exec(recordWithoutKeys)
	m.hold()
	r.exec(heldRecordWithoutKeys)
	m.due()

	_, ke1 := ke1Of(t, newPassword)
	// Another address each time, so only the name's budget can end this.
	send := func(path string, payload map[string]string) *httptest.ResponseRecorder {
		return r.send(path, encode(t, payload), r.from())
	}
	// attempts is what a stranger sees: the evaluated element is all of a KE2 that
	// is not random.
	attempts := func(login string) []string {
		var seen []string
		start := func() (element []byte) {
			answer := send("/auth/opaque/start", map[string]string{"login": login, "purpose": "sign-in", "ke1": ke1, "server_name": serverName})
			got := decode(t, answer)
			lengths := map[string]int{}
			for key, value := range got {
				lengths[key] = len(fmt.Sprint(value))
			}
			seen = append(seen, fmt.Sprint(answer.Code, lengths))
			if answer.Code != http.StatusOK {
				return nil
			}
			return unb64(t, got["ke2"].(string))[:33]
		}
		before := start()
		answer := send("/auth/login", map[string]string{"login": login, "password": "x"})
		seen = append(seen, fmt.Sprint(answer.Code, answer.Body))
		if after := start(); before == nil || !bytes.Equal(before, after) {
			t.Errorf("%s: the answer changed between two starts", login)
		}
		start()
		return seen
	}
	want := attempts("nobody@example.com")
	if !strings.HasPrefix(want[3], "429") {
		t.Fatalf("the limit does not end this: %v", want)
	}
	if r.count(`SELECT COUNT(*) FROM pending_password_resets`) != 1 {
		t.Fatal("no reset is held")
	}
	if got := attempts(owner); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if r.count(`SELECT COUNT(*) FROM pending_password_resets`) != 0 {
		t.Fatal("the reset was not applied between the starts")
	}
}

// A token can die between the check of the code and the write.
func TestATokenThatDiesMeanwhileResetsNothing(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	m := r.member(owner)
	m.enrollTOTP()
	body := r.resetBody(r.resetToken(owner, m.recoveryCode), newPassword)
	body["code"] = m.code()
	r.auth.AttachTOTPChallengeIssuer(afterResetCode{r.totp, func() { r.exec(`DELETE FROM password_reset_tokens`) }})
	wants(t, r.post("/auth/reset-password", body), http.StatusUnauthorized, "invalid_reset_token")
	if right, _ := r.signsIn(owner, ownerPassword); !right {
		t.Fatal("a dead token changed the password")
	}
}

func TestABrokenDatabaseStopsAReset(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	m := r.member(owner)
	token := r.resetToken(owner, m.recoveryCode)
	body := r.resetBody(token, newPassword)
	r.exec(`ALTER TABLE pending_password_resets RENAME TO away`)
	_, answer := r.start(owner, ownerPassword, "")
	wants(t, answer, http.StatusInternalServerError, "internal_error")
	must(t, r.store.Close())
	wants(t, r.post("/auth/reset-password", body), http.StatusInternalServerError, "internal_error")
	wants(t, r.post("/auth/opaque/register", map[string]string{"reset_token": token}), http.StatusInternalServerError, "internal_error")
}

func TestTheLogHoldsNothingOfAReset(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	m := r.member(owner)
	var standard bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&standard)
	defer log.SetOutput(previous)

	token := r.resetToken(owner, m.recoveryCode)
	body := r.resetBody(token, newPassword)
	answer := r.post("/auth/reset-password", body)
	wants(t, answer, http.StatusOK, "")
	wants(t, r.post("/auth/reset-password", body), http.StatusUnauthorized, "invalid_reset_token")
	written := standard.String() + r.logged.String()
	for _, secret := range []string{
		owner, newPassword, m.recoveryCode, token, security.HashToken(token), body["ticket"], body["registration_record"],
		decode(t, answer)["recovery_code"].(string),
	} {
		if strings.Contains(written, secret) {
			t.Error("the log holds a secret of the reset")
		}
	}
	for _, line := range strings.Split(written, "\n") {
		if strings.Contains(line, "register_start") && strings.Contains(line, "operation=reset") && strings.Contains(line, m.id) {
			return
		}
	}
	t.Error("the request for the record is not in the log with its account")
}
