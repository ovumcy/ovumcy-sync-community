package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// The test server sets no delay, so the service default applies.
const defaultPasswordResetTOTPDelayForTest = services.DefaultPasswordResetTOTPDelay

// enrollOwnerWithRecoveryCode registers and enrolls an owner over HTTP and
// returns the session, the secret, the next unspent step and the recovery
// code enrollment rotated to.
func enrollOwnerWithRecoveryCode(t *testing.T, handler http.Handler) (token string, secret []byte, nextStep int64, recoveryCode string) {
	t.Helper()
	token = registerOwnerWithTOTP(t, handler)
	enrollResp := performJSONRequest(t, handler, http.MethodPost, "/auth/totp/enroll",
		map[string]string{"current_password": totpTestPassword}, token, http.StatusOK)
	var enrollBody struct {
		SecretBase32 string `json:"secret_base32"`
	}
	decodeResponse(t, enrollResp.Body.Bytes(), &enrollBody)
	secret, err := security.DecodeTOTPSecretBase32(enrollBody.SecretBase32)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	// The previous step, so the next unspent step is the current one: the
	// window accepts no future step.
	step := enrollmentTOTPStep()
	verifyResp := performJSONRequest(t, handler, http.MethodPost, "/auth/totp/verify",
		map[string]string{"code": security.GenerateTOTPCode(secret, step)}, token, http.StatusOK)
	var verifyBody struct {
		RecoveryCode string `json:"recovery_code"`
	}
	decodeResponse(t, verifyResp.Body.Bytes(), &verifyBody)
	if verifyBody.RecoveryCode == "" {
		t.Fatal("enrollment returned no recovery code")
	}
	return token, secret, step + 1, verifyBody.RecoveryCode
}

func newPendingResetTestServer(t *testing.T) http.Handler {
	t.Helper()
	return newTestServerWithOptions(t, serverTestOptions{
		authRateLimitCount:  100,
		authRateLimitWindow: 15 * time.Minute,
		syncRateLimitCount:  100,
		syncRateLimitWindow: time.Minute,
		enableTOTP:          true,
	})
}

// forgotForTOTPOwner proves the recovery code and returns the reset token,
// asserting the response tells the client a TOTP code is needed for an
// immediate reset.
func forgotForTOTPOwner(t *testing.T, handler http.Handler, recoveryCode string) string {
	t.Helper()
	response := performJSONRequest(t, handler, http.MethodPost, "/auth/forgot-password",
		map[string]string{"login": "owner@example.com", "recovery_code": recoveryCode}, "", http.StatusOK)
	var body struct {
		ResetToken                    string `json:"reset_token"`
		TOTPRequiredForImmediateReset *bool  `json:"totp_required_for_immediate_reset"`
	}
	decodeResponse(t, response.Body.Bytes(), &body)
	if body.ResetToken == "" {
		t.Fatal("forgot-password returned no reset token")
	}
	if body.TOTPRequiredForImmediateReset == nil || !*body.TOTPRequiredForImmediateReset {
		t.Fatalf("totp_required_for_immediate_reset must be true for a TOTP account: %s", response.Body.String())
	}
	return body.ResetToken
}

type resetPasswordAnswer struct {
	RecoveryCode string     `json:"recovery_code"`
	ResetState   string     `json:"reset_state"`
	EffectiveAt  *time.Time `json:"effective_at"`
}

// A code-less reset of a TOTP account over HTTP: 200 reset_state pending with
// effective_at one delay out; the caller's session survives and reports the
// held reset; the held password does not sign in; GET /account/pending-reset
// reports it; DELETE cancels it, returns a fresh recovery code and ends the
// caller's session.
func TestCodelessResetOfATOTPAccountIsPendingOverHTTP(t *testing.T) {
	handler := newPendingResetTestServer(t)
	token, secret, nextStep, recoveryCode := enrollOwnerWithRecoveryCode(t, handler)
	resetToken := forgotForTOTPOwner(t, handler, recoveryCode)

	before := time.Now().UTC()
	resetResp := performJSONRequest(t, handler, http.MethodPost, "/auth/reset-password",
		map[string]string{"reset_token": resetToken, "new_password": "a brand new held password"}, "", http.StatusOK)
	var reset resetPasswordAnswer
	decodeResponse(t, resetResp.Body.Bytes(), &reset)
	if reset.ResetState != "pending" {
		t.Fatalf("reset_state = %q, want pending: %s", reset.ResetState, resetResp.Body.String())
	}
	if reset.EffectiveAt == nil {
		t.Fatal("a pending reset must carry effective_at")
	}
	wantEarliest := before.Add(defaultPasswordResetTOTPDelayForTest - time.Minute)
	wantLatest := time.Now().UTC().Add(defaultPasswordResetTOTPDelayForTest + time.Minute)
	if reset.EffectiveAt.Before(wantEarliest) || reset.EffectiveAt.After(wantLatest) {
		t.Fatalf("effective_at = %s, want about %s from now", reset.EffectiveAt, defaultPasswordResetTOTPDelayForTest)
	}
	if reset.RecoveryCode == "" {
		t.Fatal("a pending reset still returns the recovery code it will install")
	}

	// The spent token cannot be replayed.
	performJSONRequest(t, handler, http.MethodPost, "/auth/reset-password",
		map[string]string{"reset_token": resetToken, "new_password": "another held password"}, "", http.StatusUnauthorized)

	sessionResp := performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusOK)
	var session struct {
		PendingPasswordResetEffectiveAt *time.Time `json:"pending_password_reset_effective_at"`
	}
	decodeResponse(t, sessionResp.Body.Bytes(), &session)
	if session.PendingPasswordResetEffectiveAt == nil || !session.PendingPasswordResetEffectiveAt.Equal(*reset.EffectiveAt) {
		t.Fatalf("pending_password_reset_effective_at = %v, want %s", session.PendingPasswordResetEffectiveAt, reset.EffectiveAt)
	}

	pendingResp := performJSONRequest(t, handler, http.MethodGet, "/account/pending-reset", nil, token, http.StatusOK)
	var pending struct {
		Pending     bool       `json:"pending"`
		RequestedAt *time.Time `json:"requested_at"`
		EffectiveAt *time.Time `json:"effective_at"`
	}
	decodeResponse(t, pendingResp.Body.Bytes(), &pending)
	if !pending.Pending || pending.RequestedAt == nil || pending.EffectiveAt == nil || !pending.EffectiveAt.Equal(*reset.EffectiveAt) {
		t.Fatalf("GET /account/pending-reset = %s, want pending with effective_at %s", pendingResp.Body.String(), reset.EffectiveAt)
	}

	// The held password does not sign in before effective_at.
	performJSONRequest(t, handler, http.MethodPost, "/auth/login",
		map[string]string{"login": "owner@example.com", "password": "a brand new held password"}, "", http.StatusUnauthorized)

	// A bearer token alone cannot cancel: the cancel hands out a recovery
	// code, so it needs the password and a current TOTP code.
	performJSONRequest(t, handler, http.MethodDelete, "/account/pending-reset",
		map[string]string{"current_password": "not the password at all", "code": security.GenerateTOTPCode(secret, nextStep)}, token, http.StatusUnauthorized)
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusOK)

	cancelResp := performJSONRequest(t, handler, http.MethodDelete, "/account/pending-reset",
		map[string]string{"current_password": totpTestPassword, "code": security.GenerateTOTPCode(secret, nextStep)}, token, http.StatusOK)
	var cancel struct {
		Status       string `json:"status"`
		RecoveryCode string `json:"recovery_code"`
	}
	decodeResponse(t, cancelResp.Body.Bytes(), &cancel)
	if cancel.Status != "pending_reset_cancelled" || cancel.RecoveryCode == "" {
		t.Fatalf("cancel = %s, want pending_reset_cancelled with a recovery code", cancelResp.Body.String())
	}
	if cancel.RecoveryCode == recoveryCode || cancel.RecoveryCode == reset.RecoveryCode {
		t.Fatal("cancel must rotate to a code neither the owner nor the reset held")
	}
	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusUnauthorized)
}

// A reset carrying a current TOTP code over HTTP: a wrong code answers 401
// totp_invalid_code and leaves the token usable; the right code completes at
// once (reset_state completed, no effective_at), ends the old session and
// keeps TOTP, so the new password meets a TOTP challenge.
func TestResetWithATOTPCodeCompletesOverHTTP(t *testing.T) {
	handler := newPendingResetTestServer(t)
	token, secret, nextStep, recoveryCode := enrollOwnerWithRecoveryCode(t, handler)
	resetToken := forgotForTOTPOwner(t, handler, recoveryCode)
	const newPassword = "a brand new immediate password"

	wrongCode := security.GenerateTOTPCode(secret, nextStep+40)
	wrong := performJSONRequest(t, handler, http.MethodPost, "/auth/reset-password",
		map[string]string{"reset_token": resetToken, "new_password": newPassword, "code": wrongCode}, "", http.StatusUnauthorized)
	expectErrorKey(t, wrong.Body.Bytes(), "totp_invalid_code")

	resetResp := performJSONRequest(t, handler, http.MethodPost, "/auth/reset-password",
		map[string]string{
			"reset_token":  resetToken,
			"new_password": newPassword,
			"code":         security.GenerateTOTPCode(secret, nextStep),
		}, "", http.StatusOK)
	var reset resetPasswordAnswer
	decodeResponse(t, resetResp.Body.Bytes(), &reset)
	if reset.ResetState != "completed" || reset.EffectiveAt != nil || reset.RecoveryCode == "" {
		t.Fatalf("reset = %s, want completed with a recovery code and no effective_at", resetResp.Body.String())
	}

	performJSONRequest(t, handler, http.MethodGet, "/auth/session", nil, token, http.StatusUnauthorized)

	loginResp := performJSONRequest(t, handler, http.MethodPost, "/auth/login",
		map[string]string{"login": "owner@example.com", "password": newPassword}, "", http.StatusOK)
	var login struct {
		SessionToken  string `json:"session_token"`
		TOTPChallenge *struct {
			ChallengeID string `json:"challenge_id"`
		} `json:"totp_challenge"`
	}
	decodeResponse(t, loginResp.Body.Bytes(), &login)
	if login.SessionToken != "" || login.TOTPChallenge == nil || login.TOTPChallenge.ChallengeID == "" {
		t.Fatalf("login after a coded reset must meet a TOTP challenge: %s", loginResp.Body.String())
	}
}
