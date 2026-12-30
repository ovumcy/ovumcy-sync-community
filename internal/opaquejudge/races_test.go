package opaquejudge

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Two requests at the same moment that change one account. Whichever comes
// first, the account ends in the state of one of them and never in a mixture.

const raceRounds = 5

// atOnce sends all requests together and returns their answers in order.
func atOnce(requests ...func() *httptest.ResponseRecorder) []*httptest.ResponseRecorder {
	answers := make([]*httptest.ResponseRecorder, len(requests))
	begin := make(chan struct{})
	var wait sync.WaitGroup
	for i, send := range requests {
		wait.Go(func() {
			<-begin
			answers[i] = send()
		})
	}
	close(begin)
	wait.Wait()
	return answers
}

// prepared is the second request of a, ready to be sent.
func (m *member) prepared(a action) func() *httptest.ResponseRecorder {
	m.t.Helper()
	step := m.begun(a.purpose)
	body := encode(m.t, m.body(a, step))
	header := step.header(m.t, a.target, body)
	return func() *httptest.ResponseRecorder { return m.call(a.method, a.path, body, proofOf(header)) }
}

// A reset ends every session, so a password change beside it either came first,
// and then the reset's token is gone with it, or it changes nothing.
func TestAPasswordChangeAndAResetAtOnce(t *testing.T) {
	const resetPassword = "the pass phrase of the reset"
	for range raceRounds {
		r := newRoutes(t, routeOptions{limit: 100})
		m := r.member(owner)
		change := m.prepared(actions["change-password"])
		body := encode(t, r.resetBody(r.resetToken(owner, m.recoveryCode), resetPassword))
		answers := atOnce(change, func() *httptest.ResponseRecorder { return r.send("/auth/reset-password", body, nil) })

		changed, reset := answers[0].Code == http.StatusOK, answers[1].Code == http.StatusOK
		if changed == reset {
			t.Fatalf("change %d %s, reset %d %s", answers[0].Code, answers[0].Body, answers[1].Code, answers[1].Body)
		}
		r.wantsNoPassword(owner, ownerPassword)
		sessions := r.count(`SELECT COUNT(*) FROM sessions WHERE account_id = ?`, m.id)
		if changed {
			r.wantsNoPassword(owner, resetPassword)
			if sessions != 1 {
				t.Fatalf("%d sessions after a change", sessions)
			}
			r.wantsPassword(owner, newPassword)
			continue
		}
		r.wantsNoPassword(owner, newPassword)
		if sessions != 0 {
			t.Fatalf("%d sessions after a reset", sessions)
		}
		r.wantsPassword(owner, resetPassword)
	}
}

// A sign-in beside the deletion of its account leaves no session behind.
func TestADeletionAndASignInAtOnce(t *testing.T) {
	for range raceRounds {
		r := newRoutes(t, routeOptions{limit: 100})
		m := r.member(owner)
		remove := m.prepared(actions["delete-account"])
		body := encode(t, map[string]string{"login": owner})
		proof := r.proven(owner, body)
		answers := atOnce(remove, func() *httptest.ResponseRecorder { return r.send("/auth/login", body, proofOf(proof)) })

		wants(t, answers[0], http.StatusOK, "")
		if code := answers[1].Code; code != http.StatusOK && code != http.StatusConflict {
			t.Fatalf("sign-in: %d %s", code, answers[1].Body)
		}
		for _, table := range []string{"accounts", "sessions", "totp_challenges", "password_reset_tokens"} {
			if left := r.count(`SELECT COUNT(*) FROM ` + table); left != 0 {
				t.Fatalf("%d rows left in %s", left, table)
			}
		}
	}
}

// A due reset and its cancel cannot both happen: either the held password came
// into force, or the present one stays and the second factor with it.
func TestTheCancelOfADueResetAndASignInAtOnce(t *testing.T) {
	for range raceRounds {
		r := newRoutes(t, routeOptions{limit: 100})
		m := r.member(owner)
		m.enrollTOTP()
		m.hold()
		cancel := m.prepared(actions["cancel-reset"])
		m.due()
		body := encode(t, map[string]string{"login": owner, "password": "any pass phrase at all"})
		answers := atOnce(cancel, func() *httptest.ResponseRecorder { return r.send("/auth/login", body, nil) })

		wants(t, answers[1], http.StatusUnauthorized, "invalid_credentials")
		secondFactor := r.count(`SELECT COUNT(*) FROM accounts WHERE id = ? AND totp_enabled = 1`, m.id) == 1
		if cancelled := answers[0].Code == http.StatusOK; cancelled != secondFactor {
			t.Fatalf("cancel %d %s, second factor %v", answers[0].Code, answers[0].Body, secondFactor)
		}
		if r.count(`SELECT COUNT(*) FROM pending_password_resets`) != 0 || r.count(`SELECT COUNT(*) FROM sessions`) != 0 {
			t.Fatal("a held reset or a session is left")
		}
	}
}
